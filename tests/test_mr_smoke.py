import os
import pathlib
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import test_image_test_direct as common
image_test=common.image_test

class MRSmokePullTests(unittest.TestCase):
    def test_mr_local_image_never_pulled(self):
        client=common.client_for(common.container())
        env={'TEST_IMAGES':'cluster-worker','TEST_DIRECT_REQUIRED':'true','TEST_HEALTHCHECK':'false','TEST_PULL':'false',**common.DEFAULT}
        with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(image_test.docker,'from_env',return_value=client,create=True), mock.patch.object(image_test,'save_logs',return_value='reason="database configuration unavailable"'):
            image_test.main()
        client.images.pull.assert_not_called()
        client.containers.create.assert_called_once()

    def test_default_remote_path_still_pulls(self):
        client=common.client_for(common.container())
        env={'TEST_IMAGES':'cluster-worker','TEST_DIRECT_REQUIRED':'true','TEST_HEALTHCHECK':'false',**common.DEFAULT}
        with mock.patch.dict(os.environ,env,clear=True), mock.patch.object(image_test.docker,'from_env',return_value=client,create=True), mock.patch.object(image_test,'save_logs',return_value='reason="database configuration unavailable"'):
            image_test.main()
        client.images.pull.assert_called_once()

if __name__=='__main__':unittest.main()
