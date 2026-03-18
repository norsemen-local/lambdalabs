#!/usr/bin/env python3
"""
Token Manager for LambdaLabs Upload Protection
Handles per-deployment token generation, SSM Parameter Store storage/retrieval,
and token validation for securing web shell uploads.
"""
import secrets
import boto3
from typing import Optional
from botocore.exceptions import ClientError
from datetime import datetime


class TokenManager:
    """Manages per-deployment upload tokens via AWS SSM Parameter Store"""

    SSM_PARAMETER_PREFIX = "/lambdalabs"
    TOKEN_BYTES = 32  # 64-char hex string = 256 bits of entropy
    HEADER_NAME = "X-Upload-Token"

    def __init__(self, session=None):
        """
        Initialize TokenManager.

        Args:
            session: Optional boto3.Session. If None, uses default credentials.
        """
        self.session = session or boto3.Session()
        self.ssm_client = self.session.client("ssm")

    # ------------------------------------------------------------------
    # Token generation
    # ------------------------------------------------------------------

    @staticmethod
    def generate_token() -> str:
        """
        Generate a cryptographically secure random token.

        Returns:
            64-character hex string (256 bits of entropy).
        """
        return secrets.token_hex(TokenManager.TOKEN_BYTES)

    # ------------------------------------------------------------------
    # SSM Parameter Store operations
    # ------------------------------------------------------------------

    def _parameter_name(self, stack_name: str) -> str:
        """Build the SSM parameter name for a given stack."""
        return f"{self.SSM_PARAMETER_PREFIX}/{stack_name}/upload-token"

    def store_token(self, stack_name: str, token: str) -> bool:
        """
        Store the upload token in SSM Parameter Store as a SecureString.

        Args:
            stack_name: CloudFormation stack name (used as namespace).
            token: The token value to store.

        Returns:
            True if stored successfully, False otherwise.
        """
        param_name = self._parameter_name(stack_name)

        try:
            # Note: Tags cannot be used with Overwrite=True in SSM.
            # We first try without Overwrite (new parameter), then fall back
            # to Overwrite if the parameter already exists.
            try:
                self.ssm_client.put_parameter(
                    Name=param_name,
                    Description=f"LambdaLabs upload token for stack {stack_name}",
                    Value=token,
                    Type="SecureString",
                )
                # Tag the parameter separately (only works on new parameters)
                try:
                    # Get the parameter ARN for tagging
                    param_info = self.ssm_client.describe_parameters(
                        ParameterFilters=[{"Key": "Name", "Values": [param_name]}]
                    )
                    if param_info.get("Parameters"):
                        # Tags are applied via AddTagsToResource with the parameter name
                        self.ssm_client.add_tags_to_resource(
                            ResourceType="Parameter",
                            ResourceId=param_name,
                            Tags=[
                                {"Key": "Project", "Value": "lambdalabs"},
                                {"Key": "StackName", "Value": stack_name},
                                {"Key": "Purpose", "Value": "upload-protection"},
                                {"Key": "CreatedAt", "Value": datetime.utcnow().isoformat()},
                            ],
                        )
                except Exception:
                    pass  # Tagging is best-effort, don't fail the deployment

            except ClientError as e:
                if e.response["Error"]["Code"] == "ParameterAlreadyExists":
                    # Parameter exists — overwrite without tags
                    self.ssm_client.put_parameter(
                        Name=param_name,
                        Description=f"LambdaLabs upload token for stack {stack_name}",
                        Value=token,
                        Type="SecureString",
                        Overwrite=True,
                    )
                else:
                    raise

            print(f"[SUCCESS] Upload token stored in SSM: {param_name}")
            return True

        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            print(f"[ERROR] Failed to store token in SSM ({error_code}): {e.response['Error']['Message']}")
            return False

        except Exception as e:
            print(f"[ERROR] Unexpected error storing token: {str(e)}")
            return False

    def retrieve_token(self, stack_name: str) -> Optional[str]:
        """
        Retrieve the upload token from SSM Parameter Store.

        Only the deployer (or anyone with the same AWS credentials) can
        decrypt the SecureString parameter.

        Args:
            stack_name: CloudFormation stack name.

        Returns:
            Decrypted token string, or None if retrieval fails.
        """
        param_name = self._parameter_name(stack_name)

        try:
            response = self.ssm_client.get_parameter(
                Name=param_name,
                WithDecryption=True,
            )
            token = response["Parameter"]["Value"]
            print(f"[SUCCESS] Upload token retrieved from SSM: {param_name}")
            return token

        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "ParameterNotFound":
                print(f"[ERROR] No upload token found for stack '{stack_name}'")
                print("[INFO] The token may not have been created yet, or the stack name is incorrect.")
            elif error_code == "AccessDeniedException":
                print(f"[ERROR] Access denied retrieving token from SSM")
                print("[INFO] Only the deployer's AWS credentials can decrypt the token.")
            else:
                print(f"[ERROR] Failed to retrieve token ({error_code}): {e.response['Error']['Message']}")
            return None

        except Exception as e:
            print(f"[ERROR] Unexpected error retrieving token: {str(e)}")
            return None

    def delete_token(self, stack_name: str) -> bool:
        """
        Delete the upload token from SSM Parameter Store.

        Args:
            stack_name: CloudFormation stack name.

        Returns:
            True if deleted successfully (or already absent), False on error.
        """
        param_name = self._parameter_name(stack_name)

        try:
            self.ssm_client.delete_parameter(Name=param_name)
            print(f"[SUCCESS] Upload token deleted from SSM: {param_name}")
            return True

        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "ParameterNotFound":
                print(f"[INFO] Token parameter already absent: {param_name}")
                return True  # Not an error — already cleaned up
            else:
                print(f"[ERROR] Failed to delete token ({error_code}): {e.response['Error']['Message']}")
                return False

        except Exception as e:
            print(f"[ERROR] Unexpected error deleting token: {str(e)}")
            return False

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    def generate_and_store(self, stack_name: str) -> Optional[str]:
        """
        Generate a new token and store it in SSM in one step.

        Args:
            stack_name: CloudFormation stack name.

        Returns:
            The generated token string, or None if storage failed.
        """
        token = self.generate_token()
        if self.store_token(stack_name, token):
            return token
        return None

    @staticmethod
    def get_ssm_parameter_name(stack_name: str) -> str:
        """
        Get the SSM parameter name for a given stack (for display/logging).

        Args:
            stack_name: CloudFormation stack name.

        Returns:
            Full SSM parameter path.
        """
        return f"{TokenManager.SSM_PARAMETER_PREFIX}/{stack_name}/upload-token"
