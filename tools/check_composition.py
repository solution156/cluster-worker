#!/usr/bin/env python3
"""Check rendered local chart composition; no cluster or Helm installation access."""
import argparse
import pathlib
import sys

import yaml


def inspect(paths, profile, release_namespace):
    documents = []
    for path in paths:
        with pathlib.Path(path).open(encoding='utf-8') as stream:
            documents.extend(obj for obj in yaml.safe_load_all(stream) if obj is not None)
    if not documents:
        raise ValueError('no rendered resources')
    workloads, apis = [], []
    identities = set()
    cluster_scoped = {'ClusterRole', 'ClusterRoleBinding', 'CustomResourceDefinition', 'Namespace', 'StorageClass', 'PriorityClass', 'MutatingWebhookConfiguration', 'ValidatingWebhookConfiguration', 'APIService'}
    for obj in documents:
        if not isinstance(obj, dict) or not isinstance(obj.get('metadata'), dict):
            raise ValueError('invalid rendered object')
        kind = obj.get('kind')
        meta = obj['metadata']
        name = meta.get('name')
        if not kind or not isinstance(name, str) or not name:
            raise ValueError('resource identity missing')
        namespace = '' if kind in cluster_scoped else meta.get('namespace', release_namespace)
        identity = (obj.get('apiVersion'), kind, namespace, name)
        if identity in identities:
            raise ValueError('duplicate resource: '+kind+'/'+str(namespace)+'/'+name)
        identities.add(identity)
        if kind not in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob'):
            continue
        spec = obj.get('spec') or {}
        if kind == 'CronJob':
            pod = (((spec.get('jobTemplate') or {}).get('spec') or {}).get('template') or {})
        else:
            pod = spec.get('template') or {}
        containers = ((pod.get('spec') or {}).get('containers') or [])
        for container in containers:
            command = container.get('command') or []
            env = {e.get('name') for e in (container.get('env') or []) if isinstance(e, dict)}
            if (command and command[0] == '/worker') or {'DBAAS_CLUSTER_ID', 'DBAAS_KUBE_URL'} <= env:
                if kind != 'Deployment' or spec.get('replicas', 1) != 1:
                    raise ValueError('worker must be one Deployment replica')
                workloads.append((obj, container))
            if command and command[0] == '/api':
                apis.append((obj, container))
    expected = {'runtime-only': 0, 'legacy': 1, 'postgresql-pilot': 1}[profile]
    if len(workloads) != expected:
        raise ValueError(f'{profile}: expected {expected} worker workload(s), found {len(workloads)}')
    if profile == 'runtime-only' and apis:
        raise ValueError('runtime-only must not include an API workload')
    if profile in ('legacy', 'postgresql-pilot') and len(apis) != 1:
        raise ValueError(f'{profile}: expected one API workload, found {len(apis)}')
    if profile == 'postgresql-pilot':
        if workloads[0][1].get('image') == apis[0][1].get('image'):
            raise ValueError('pilot worker and API must use separate image references')
        def db_secret(workload):
            pod = workload[0]['spec']['template']['spec']
            for volume in pod.get('volumes', []):
                if volume.get('name') == 'db':
                    return (volume.get('secret') or {}).get('secretName')
            return None
        worker_secret, api_secret = db_secret(workloads[0]), db_secret(apis[0])
        if not worker_secret or not api_secret or worker_secret == api_secret:
            raise ValueError('pilot API and worker need distinct DB Secret references')
    return len(documents), len(apis), len(workloads)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=['legacy', 'runtime-only', 'postgresql-pilot'], required=True)
    parser.add_argument('--release-namespace', required=True)
    parser.add_argument('manifests', nargs='+')
    args = parser.parse_args()
    try:
        resources, apis, workers = inspect(args.manifests, args.profile, args.release_namespace)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f'composition rejected: {error}', file=sys.stderr)
        return 1
    print(f'composition OK: profile={args.profile} resources={resources} api={apis} workers={workers}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
