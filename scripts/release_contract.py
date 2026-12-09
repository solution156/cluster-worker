#!/usr/bin/env python3
"""Validate release receipt structure and digest consistency, NOT authenticity.

This checker cannot establish scan coverage, signature validity, Harbor read-back,
GitLab protected refs or evidence provenance. It is not a release authorization
and must not be used as a downstream trigger. The FULL pipeline remains blocked.
"""
import re

HEX64 = re.compile(r'^[0-9a-f]{64}$')
SHA = re.compile(r'^sha256:[0-9a-f]{64}$')
GIT_SHA = re.compile(r'^[0-9a-f]{40}$')
VERSION = re.compile(r'^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?$')
TAG = re.compile(r'^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$')
FIELDS = {'schema','component','source_project','source_sha','release_tag','pipeline_id','image','scan_digest','smoke_digest','signature_digest','evidence','chart','inventory'}


def validate(receipt, policy):
    """Check shapes only; caller must independently verify every asserted fact."""
    if type(receipt) is not dict or set(receipt) != FIELDS or type(policy) is not dict or set(policy) != {'source_project','image_repository'}:
        raise ValueError('invalid receipt or policy shape')
    if receipt['schema'] != 1 or type(receipt['schema']) is not int or receipt['component'] != 'cluster-worker':
        raise ValueError('unsupported component or schema')
    if not isinstance(policy['source_project'], str) or receipt['source_project'] != policy['source_project'] or not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+', policy['source_project']):
        raise ValueError('unexpected source project')
    if not isinstance(receipt['source_sha'],str) or not GIT_SHA.fullmatch(receipt['source_sha']) or not isinstance(receipt['release_tag'],str) or not TAG.fullmatch(receipt['release_tag']):
        raise ValueError('invalid source SHA or release tag')
    if type(receipt['pipeline_id']) is not int or receipt['pipeline_id'] <= 0 or receipt['inventory'] != ['cluster-worker']:
        raise ValueError('invalid pipeline or inventory')
    image = receipt['image']
    if not isinstance(image,str) or image.count('@') != 1:
        raise ValueError('image must have immutable digest')
    repository,digest=image.split('@')
    if not isinstance(policy['image_repository'],str) or repository != policy['image_repository'] or not re.fullmatch(r'[a-z0-9][a-z0-9.-]*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+',repository) or not SHA.fullmatch(digest):
        raise ValueError('image outside allowed repository or invalid digest')
    if any(receipt[k] != digest for k in ('scan_digest','smoke_digest','signature_digest')):
        raise ValueError('digest mismatch')
    evidence = receipt['evidence']
    if type(evidence) is not dict or set(evidence) != {'scan_sha256','smoke_sha256','signature_sha256'} or any(not isinstance(x,str) or not HEX64.fullmatch(x) for x in evidence.values()):
        raise ValueError('invalid evidence checksums')
    chart=receipt['chart']
    if type(chart) is not dict or set(chart) != {'version','sha256'} or not isinstance(chart['version'],str) or not VERSION.fullmatch(chart['version']) or not isinstance(chart['sha256'],str) or not HEX64.fullmatch(chart['sha256']):
        raise ValueError('invalid leaf chart version or checksum')
    return image
