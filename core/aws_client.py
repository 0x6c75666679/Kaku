"""
KAKU — AWS Client Factory
Creates boto3 clients from session credentials.
Raises clear errors when credentials are missing or invalid.
"""
import boto3
from botocore.exceptions import (
    ClientError, NoCredentialsError, ProfileNotFound,
    EndpointResolutionError, NoRegionError,
)


class AWSClientError(Exception):
    """Raised when a boto3 client cannot be created or a call fails."""
    pass


def make_client(service: str, session, region_override: str = None):
    """
    Create a boto3 client for the given service using KAKU session credentials.
    Falls back to AWS profile / environment variables if no explicit keys are set.
    """
    region = region_override or session.region
    kwargs = {"region_name": region}

    ak = session.access_key
    sk = session.secret_key
    tok = session.session_token

    if ak and sk:
        kwargs["aws_access_key_id"] = ak
        kwargs["aws_secret_access_key"] = sk
        if tok:
            kwargs["aws_session_token"] = tok

    try:
        return boto3.client(service, **kwargs)
    except ProfileNotFound as e:
        raise AWSClientError(f"AWS profile not found: {e}")
    except Exception as e:
        raise AWSClientError(f"Could not create {service} client: {e}")


def call(client, method: str, **kwargs):
    """
    Call a boto3 client method and return the result.
    Converts boto3 exceptions into readable AWSClientError messages.
    """
    try:
        fn = getattr(client, method)
        return fn(**kwargs)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        msg  = e.response["Error"]["Message"]
        raise AWSClientError(f"[{code}] {msg}")
    except NoCredentialsError:
        raise AWSClientError(
            "No AWS credentials found.\n"
            "Set credentials in the SESSION tab or configure ~/.aws/credentials"
        )
    except NoRegionError:
        raise AWSClientError("No AWS region specified. Set a region in the SESSION tab.")
    except EndpointResolutionError as e:
        raise AWSClientError(f"Endpoint error: {e}")
    except Exception as e:
        raise AWSClientError(str(e))


def paginate(client, method: str, result_key: str, **kwargs):
    """
    Paginate through all results for a given boto3 client method.
    Returns a flat list of all items under result_key.
    """
    items = []
    try:
        paginator = client.get_paginator(method)
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(result_key, []))
    except Exception:
        # Fall back to single call
        try:
            resp = call(client, method, **kwargs)
            items = resp.get(result_key, [])
        except AWSClientError:
            raise
    return items
