"""
KAKU — Unit Tests: AWSClient
Run:  python -m pytest tests/ -v
  or: python -m unittest discover -s tests -v
"""
import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch, call

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ── Stub boto3 / botocore when the real packages aren't installed ─────────────
def _ensure_boto_stubs():
    if "boto3" not in sys.modules:
        boto3_mod = types.ModuleType("boto3")
        boto3_mod.client = MagicMock()
        sys.modules["boto3"] = boto3_mod

    if "botocore" not in sys.modules:
        bc = types.ModuleType("botocore")
        bc_exc = types.ModuleType("botocore.exceptions")

        class ClientError(Exception):
            def __init__(self, error_response, operation_name):
                self.response = error_response
                super().__init__(str(error_response))

        class NoCredentialsError(Exception):
            pass

        class ProfileNotFound(Exception):
            pass

        class EndpointResolutionError(Exception):
            pass

        class NoRegionError(Exception):
            pass

        bc_exc.ClientError            = ClientError
        bc_exc.NoCredentialsError     = NoCredentialsError
        bc_exc.ProfileNotFound        = ProfileNotFound
        bc_exc.EndpointResolutionError = EndpointResolutionError
        bc_exc.NoRegionError          = NoRegionError

        sys.modules["botocore"]            = bc
        sys.modules["botocore.exceptions"] = bc_exc


_ensure_boto_stubs()

from core.aws_client import AWSClientError, make_client, call as aws_call, paginate


# ─────────────────────────────────────────────────────────────────────────────
class TestAWSClientError(unittest.TestCase):
    """AWSClientError is a plain Exception subclass."""

    def test_is_exception_subclass(self):
        self.assertTrue(issubclass(AWSClientError, Exception))

    def test_message_preserved(self):
        err = AWSClientError("test message")
        self.assertEqual(str(err), "test message")

    def test_can_be_raised_and_caught(self):
        with self.assertRaises(AWSClientError):
            raise AWSClientError("boom")


# ─────────────────────────────────────────────────────────────────────────────
class _FakeSession:
    """Minimal session stub for make_client tests."""
    region        = "us-east-1"
    access_key    = ""
    secret_key    = ""
    session_token = ""


class _FakeSessionWithCreds:
    region        = "us-west-2"
    access_key    = "AKIAIOSFODNN7EXAMPLE"
    secret_key    = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    session_token = ""


class _FakeSessionWithToken:
    region        = "eu-west-1"
    access_key    = "AKIAIOSFODNN7EXAMPLE"
    secret_key    = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    session_token = "mysessiontoken"


# ─────────────────────────────────────────────────────────────────────────────
class TestMakeClient(unittest.TestCase):
    """Tests for make_client() factory."""

    @patch("core.aws_client.boto3.client")
    def test_creates_client_without_explicit_creds(self, mock_boto):
        mock_boto.return_value = MagicMock()
        make_client("sts", _FakeSession())
        mock_boto.assert_called_once_with("sts", region_name="us-east-1")

    @patch("core.aws_client.boto3.client")
    def test_creates_client_with_explicit_creds(self, mock_boto):
        mock_boto.return_value = MagicMock()
        make_client("iam", _FakeSessionWithCreds())
        mock_boto.assert_called_once_with(
            "iam",
            region_name="us-west-2",
            aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
            aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        )

    @patch("core.aws_client.boto3.client")
    def test_creates_client_with_session_token(self, mock_boto):
        mock_boto.return_value = MagicMock()
        make_client("s3", _FakeSessionWithToken())
        _, kwargs = mock_boto.call_args
        self.assertEqual(kwargs["aws_session_token"], "mysessiontoken")

    @patch("core.aws_client.boto3.client")
    def test_region_override_respected(self, mock_boto):
        mock_boto.return_value = MagicMock()
        make_client("ec2", _FakeSession(), region_override="ap-southeast-1")
        _, kwargs = mock_boto.call_args
        self.assertEqual(kwargs["region_name"], "ap-southeast-1")

    @patch("core.aws_client.boto3.client", side_effect=Exception("network error"))
    def test_generic_exception_wrapped_as_aws_client_error(self, _mock):
        with self.assertRaises(AWSClientError) as ctx:
            make_client("sts", _FakeSession())
        self.assertIn("network error", str(ctx.exception))

    @patch("core.aws_client.boto3.client")
    def test_returns_boto3_client_object(self, mock_boto):
        expected = MagicMock()
        mock_boto.return_value = expected
        result = make_client("sts", _FakeSession())
        self.assertIs(result, expected)


# ─────────────────────────────────────────────────────────────────────────────
class TestAwsCall(unittest.TestCase):
    """Tests for the aws_call() wrapper."""

    def test_calls_correct_method_and_returns_result(self):
        mock_client = MagicMock()
        mock_client.get_caller_identity.return_value = {"Account": "123456789012"}
        result = aws_call(mock_client, "get_caller_identity")
        self.assertEqual(result["Account"], "123456789012")

    def test_passes_kwargs_to_method(self):
        mock_client = MagicMock()
        mock_client.list_buckets.return_value = {"Buckets": []}
        aws_call(mock_client, "list_buckets", MaxKeys=100)
        mock_client.list_buckets.assert_called_once_with(MaxKeys=100)

    def test_client_error_wrapped(self):
        from botocore.exceptions import ClientError  # noqa (may be stub)
        mock_client = MagicMock()
        mock_client.get_caller_identity.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Forbidden"}},
            "GetCallerIdentity",
        )
        with self.assertRaises(AWSClientError) as ctx:
            aws_call(mock_client, "get_caller_identity")
        self.assertIn("AccessDenied", str(ctx.exception))

    def test_no_credentials_error_wrapped(self):
        from botocore.exceptions import NoCredentialsError  # noqa
        mock_client = MagicMock()
        mock_client.describe_instances.side_effect = NoCredentialsError()
        with self.assertRaises(AWSClientError) as ctx:
            aws_call(mock_client, "describe_instances")
        self.assertIn("No AWS credentials", str(ctx.exception))

    def test_no_region_error_wrapped(self):
        from botocore.exceptions import NoRegionError  # noqa
        mock_client = MagicMock()
        mock_client.list_buckets.side_effect = NoRegionError()
        with self.assertRaises(AWSClientError):
            aws_call(mock_client, "list_buckets")

    def test_generic_exception_wrapped(self):
        mock_client = MagicMock()
        mock_client.some_method.side_effect = RuntimeError("unexpected")
        with self.assertRaises(AWSClientError):
            aws_call(mock_client, "some_method")


# ─────────────────────────────────────────────────────────────────────────────
class TestPaginate(unittest.TestCase):
    """Tests for the paginate() helper."""

    def test_collects_all_pages(self):
        page1 = {"Users": [{"UserName": "alice"}]}
        page2 = {"Users": [{"UserName": "bob"}, {"UserName": "carol"}]}

        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = iter([page1, page2])

        mock_client = MagicMock()
        mock_client.get_paginator.return_value = mock_paginator

        result = paginate(mock_client, "list_users", "Users")
        self.assertEqual(len(result), 3)
        names = [u["UserName"] for u in result]
        self.assertIn("alice", names)
        self.assertIn("carol", names)

    def test_empty_result_key_returns_empty_list(self):
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = iter([{"Users": []}])
        mock_client = MagicMock()
        mock_client.get_paginator.return_value = mock_paginator
        result = paginate(mock_client, "list_users", "Users")
        self.assertEqual(result, [])

    def test_falls_back_to_single_call_on_paginator_error(self):
        """If get_paginator raises, paginate falls back to a direct call."""
        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = Exception("no paginator")
        mock_client.list_buckets.return_value = {"Buckets": [{"Name": "my-bucket"}]}
        result = paginate(mock_client, "list_buckets", "Buckets")
        self.assertEqual(result, [{"Name": "my-bucket"}])

    def test_passes_kwargs_to_paginator(self):
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = iter([{"Keys": []}])
        mock_client = MagicMock()
        mock_client.get_paginator.return_value = mock_paginator
        paginate(mock_client, "list_objects", "Keys", Bucket="my-bucket", Prefix="logs/")
        mock_paginator.paginate.assert_called_once_with(Bucket="my-bucket", Prefix="logs/")


if __name__ == "__main__":
    unittest.main(verbosity=2)
