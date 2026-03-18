#!/usr/bin/env python3
"""
Debug script to test S3 bucket creation and PutObject with different encryption methods.
Creates a temporary bucket, tests PutObject, and cleans up.

Usage:
    python3 tools/debug_s3_put.py
    python3 tools/debug_s3_put.py --region us-east-1
"""
import boto3
import json
import sys
import argparse
import random
import time
from botocore.exceptions import ClientError
from datetime import datetime


def create_test_bucket(s3_client, region, account_id):
    """Create a temporary test bucket"""
    bucket_name = f"lambdalabs-debug-{account_id}-{random.randint(1000, 9999)}"
    
    print(f"\n📦 Creating test bucket: {bucket_name}")
    
    try:
        create_kwargs = {
            'Bucket': bucket_name,
        }
        # us-east-1 doesn't accept LocationConstraint
        if region and region != 'us-east-1':
            create_kwargs['CreateBucketConfiguration'] = {
                'LocationConstraint': region
            }
        
        s3_client.create_bucket(**create_kwargs)
        print(f"  ✅ Bucket created: {bucket_name}")
        
        # Wait for bucket to be available
        time.sleep(2)
        return bucket_name
        
    except ClientError as e:
        error_code = e.response['Error']['Code']
        error_message = e.response['Error']['Message']
        print(f"  ❌ Bucket creation failed ({error_code}): {error_message}")
        return None
    except Exception as e:
        print(f"  ❌ Unexpected error creating bucket: {e}")
        return None


def delete_test_bucket(s3_client, bucket_name):
    """Delete the test bucket and all its objects"""
    print(f"\n🧹 Cleaning up test bucket: {bucket_name}")
    
    try:
        # Delete all objects first
        try:
            response = s3_client.list_objects_v2(Bucket=bucket_name)
            if 'Contents' in response:
                for obj in response['Contents']:
                    s3_client.delete_object(Bucket=bucket_name, Key=obj['Key'])
                    print(f"  🗑️  Deleted: {obj['Key']}")
        except Exception:
            pass
        
        # Delete the bucket
        s3_client.delete_bucket(Bucket=bucket_name)
        print(f"  ✅ Bucket deleted: {bucket_name}")
        
    except Exception as e:
        print(f"  ⚠️  Could not fully clean up bucket: {e}")
        print(f"  💡 Manually delete: aws s3 rb s3://{bucket_name} --force")


def test_put_object(s3_client, sts_client, bucket_name, test_name, **put_kwargs):
    """Test a single PutObject call and report the result"""
    key = f"debug-test/{test_name}.txt"
    body = f"Debug test: {test_name} at {datetime.now().isoformat()}"
    
    print(f"\n{'─'*60}")
    print(f"TEST: {test_name}")
    params_display = {k: str(v) for k, v in put_kwargs.items()}
    if params_display:
        print(f"  Params: {json.dumps(params_display)}")
    else:
        print(f"  Params: (none — using bucket defaults)")
    
    try:
        response = s3_client.put_object(
            Bucket=bucket_name,
            Key=key,
            Body=body.encode('utf-8'),
            **put_kwargs
        )
        sse_used = response.get('ServerSideEncryption', 'none')
        kms_key = response.get('SSEKMSKeyId', 'n/a')
        print(f"  ✅ SUCCESS — SSE: {sse_used}, KMS Key: {kms_key}")
        return True
        
    except ClientError as e:
        error_code = e.response['Error']['Code']
        error_message = e.response['Error']['Message']
        print(f"  ❌ FAILED: {error_code}")
        print(f"  Message: {error_message}")
        
        # Try to decode authorization failure
        if 'encoded authorization failure' in error_message.lower() or 'explicit deny' in error_message.lower():
            # Extract encoded message if present
            try:
                # Look for the encoded message pattern
                import re
                match = re.search(r'Encoded authorization failure message: (\S+)', error_message)
                if match:
                    encoded_msg = match.group(1)
                    decoded = sts_client.decode_authorization_message(EncodedMessage=encoded_msg)
                    decoded_json = json.loads(decoded['DecodedMessage'])
                    print(f"\n  🔍 DECODED AUTHORIZATION FAILURE:")
                    print(f"  {json.dumps(decoded_json, indent=4)}")
                else:
                    print(f"\n  💡 To decode the full error, run:")
                    print(f"     aws sts decode-authorization-message --encoded-message '<message>'")
            except Exception as decode_err:
                print(f"  ⚠️  Could not auto-decode: {decode_err}")
        
        return False
        
    except Exception as e:
        print(f"  ❌ UNEXPECTED: {type(e).__name__}: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(description='Debug S3 PutObject encryption requirements')
    parser.add_argument('--region', help='AWS region', default=None)
    parser.add_argument('--keep-bucket', action='store_true', help='Do not delete the test bucket after tests')
    args = parser.parse_args()
    
    # Create session
    session_kwargs = {}
    if args.region:
        session_kwargs['region_name'] = args.region
    
    session = boto3.Session(**session_kwargs)
    
    if not session.region_name:
        print("❌ No AWS region configured. Use --region us-east-1")
        sys.exit(1)
    
    s3_client = session.client('s3')
    sts_client = session.client('sts')
    
    # Show identity
    try:
        identity = sts_client.get_caller_identity()
        account_id = identity['Account']
        print(f"🔐 Identity: {identity['Arn']}")
        print(f"📍 Region: {session.region_name}")
        print(f"🏢 Account: {account_id}")
    except Exception as e:
        print(f"❌ Could not get identity: {e}")
        sys.exit(1)
    
    # Create test bucket
    bucket_name = create_test_bucket(s3_client, session.region_name, account_id)
    if not bucket_name:
        print("\n❌ Cannot proceed without a test bucket")
        sys.exit(1)
    
    try:
        # Run all encryption tests
        print(f"\n{'='*60}")
        print(f"🧪 TESTING S3 PUTOBJECT WITH DIFFERENT ENCRYPTION METHODS")
        print(f"   Bucket: {bucket_name}")
        print(f"{'='*60}")
        
        results = {}
        
        # Test 1: No encryption (bucket default)
        results['1-no-encryption'] = test_put_object(
            s3_client, sts_client, bucket_name,
            "no-encryption"
        )
        
        # Test 2: AES256 (SSE-S3) — current code uses this
        results['2-sse-s3-AES256'] = test_put_object(
            s3_client, sts_client, bucket_name,
            "sse-s3-AES256",
            ServerSideEncryption='AES256'
        )
        
        # Test 3: aws:kms with default key
        results['3-sse-kms-default'] = test_put_object(
            s3_client, sts_client, bucket_name,
            "sse-kms-default",
            ServerSideEncryption='aws:kms'
        )
        
        # Test 4: aws:kms with AWS-managed S3 key
        try:
            kms_client = session.client('kms')
            key_info = kms_client.describe_key(KeyId='alias/aws/s3')
            s3_kms_key_arn = key_info['KeyMetadata']['Arn']
            
            results['4-sse-kms-aws-s3-key'] = test_put_object(
                s3_client, sts_client, bucket_name,
                "sse-kms-aws-s3-key",
                ServerSideEncryption='aws:kms',
                SSEKMSKeyId=s3_kms_key_arn
            )
        except Exception as e:
            print(f"\n⏭️  Skipping test 4 (aws/s3 key): {e}")
            results['4-sse-kms-aws-s3-key'] = 'SKIPPED'
        
        # Test 5: aws:kms with DSSE-KMS
        results['5-dsse-kms'] = test_put_object(
            s3_client, sts_client, bucket_name,
            "dsse-kms",
            ServerSideEncryption='aws:kms:dsse'
        )
        
        # Summary
        print(f"\n{'='*60}")
        print(f"📊 RESULTS SUMMARY")
        print(f"{'='*60}")
        for test_name, result in results.items():
            if result == 'SKIPPED':
                icon = '⏭️ '
                status = 'SKIPPED'
            elif result:
                icon = '✅'
                status = 'SUCCESS'
            else:
                icon = '❌'
                status = 'FAILED'
            print(f"  {icon} {test_name}: {status}")
        
        # Recommendation
        print(f"\n{'='*60}")
        print(f"💡 RECOMMENDATION")
        print(f"{'='*60}")
        if results.get('1-no-encryption'):
            print("  → Remove ServerSideEncryption parameter entirely")
            print("  → Let the bucket's default encryption handle it")
        elif results.get('3-sse-kms-default'):
            print("  → Change to: ServerSideEncryption='aws:kms'")
        elif results.get('4-sse-kms-aws-s3-key'):
            print(f"  → Change to: ServerSideEncryption='aws:kms', SSEKMSKeyId='{s3_kms_key_arn}'")
        elif results.get('2-sse-s3-AES256'):
            print("  → Current AES256 encryption works fine (issue may be elsewhere)")
        else:
            print("  → All methods failed! The SCP may block all PutObject operations.")
            print("  → Contact devops to check the SCP conditions for s3:PutObject")
        
    finally:
        # Cleanup
        if not args.keep_bucket:
            delete_test_bucket(s3_client, bucket_name)
        else:
            print(f"\n📦 Bucket kept: {bucket_name}")
            print(f"   Delete manually: aws s3 rb s3://{bucket_name} --force")


if __name__ == '__main__':
    main()
