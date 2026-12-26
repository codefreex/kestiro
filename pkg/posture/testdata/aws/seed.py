# Fills a local AWS test server (moto) with a small company that has one of
# every weakness the checks look for. Run it inside the server's container:
#   python seed.py http://127.0.0.1:5000
import io, json, sys, zipfile

import boto3
from botocore.config import Config

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
KEY = dict(aws_access_key_id="testing", aws_secret_access_key="testing")


def client(name, region="eu-central-1"):
    return boto3.client(name, region_name=region, endpoint_url=URL, config=Config(s3={"addressing_style": "path"}), **KEY)


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def trust(principal, **more):
    return doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **more})


iam, s3, ec2, rds = client("iam"), client("s3"), client("ec2"), client("rds")
me = client("sts").get_caller_identity()["Account"]

# The read-only role of Kestiro, with the mark that proves who owns the account.
iam.create_role(RoleName="kestiro-read-only", AssumeRolePolicyDocument=trust({"AWS": f"arn:aws:iam::{me}:root"}, Condition={"StringEquals": {"sts:ExternalId": "lab-external-id"}}),
                Tags=[{"Key": "kestiro-verify", "Value": "LABTOKEN"}])
iam.put_role_policy(RoleName="kestiro-read-only", PolicyName="read", PolicyDocument=doc(allow(["iam:Get*", "iam:List*", "s3:GetBucket*", "s3:ListAllMyBuckets"])))

# People and programs.
admin = iam.create_policy(PolicyName="FullControl", PolicyDocument=doc(allow("*")))["Policy"]["Arn"]
iam.create_user(UserName="olivia", Tags=[{"Key": "owner", "Value": "olivia"}])
iam.create_login_profile(UserName="olivia", Password="Lab-Password-1!")
iam.attach_user_policy(UserName="olivia", PolicyArn=admin)
iam.create_user(UserName="peter")
iam.create_login_profile(UserName="peter", Password="Lab-Password-1!")
iam.create_group(GroupName="support")
iam.add_user_to_group(GroupName="support", UserName="peter")
iam.put_group_policy(GroupName="support", PolicyName="read-customers", PolicyDocument=doc(allow(["s3:GetObject", "s3:ListBucket"], ["arn:aws:s3:::lab-customer-data", "arn:aws:s3:::lab-customer-data/*"])))
iam.create_user(UserName="deploy-bot")
iam.attach_user_policy(UserName="deploy-bot", PolicyArn=admin)
iam.create_access_key(UserName="deploy-bot")
iam.create_user(UserName="old-export")
iam.create_access_key(UserName="old-export")
iam.put_user_policy(UserName="old-export", PolicyName="write-customers", PolicyDocument=doc(allow("s3:PutObject", "arn:aws:s3:::lab-customer-data/*")))
iam.create_user(UserName="helper")
iam.put_user_policy(UserName="helper", PolicyName="hire", PolicyDocument=doc(allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])))

# Roles.
iam.create_role(RoleName="web-server", AssumeRolePolicyDocument=trust({"Service": "ec2.amazonaws.com"}))
iam.put_role_policy(RoleName="web-server", PolicyName="customer-files", PolicyDocument=doc(allow(["s3:GetObject", "s3:ListBucket"], ["arn:aws:s3:::lab-customer-data", "arn:aws:s3:::lab-customer-data/*"])))
iam.create_instance_profile(InstanceProfileName="web-server")
iam.add_role_to_instance_profile(InstanceProfileName="web-server", RoleName="web-server")
iam.create_role(RoleName="metrics-vendor", AssumeRolePolicyDocument=trust({"AWS": "arn:aws:iam::464622532012:root"}))
iam.put_role_policy(RoleName="metrics-vendor", PolicyName="wide", PolicyDocument=doc(allow(["s3:*", "ec2:*"])))
iam.create_role(RoleName="backup-vendor", AssumeRolePolicyDocument=trust({"AWS": "arn:aws:iam::111122223333:root"}, Condition={"StringEquals": {"sts:ExternalId": "42"}}))
iam.put_role_policy(RoleName="backup-vendor", PolicyName="read", PolicyDocument=doc(allow(["s3:GetObject", "s3:ListBucket"], ["arn:aws:s3:::lab-customer-data", "arn:aws:s3:::lab-customer-data/*"])))
iam.create_role(RoleName="open-role", AssumeRolePolicyDocument=trust({"AWS": "*"}))
iam.put_role_policy(RoleName="open-role", PolicyName="read", PolicyDocument=doc(allow("s3:GetObject", "arn:aws:s3:::lab-reports/*")))
iam.create_open_id_connect_provider(Url="https://token.actions.githubusercontent.com", ClientIDList=["sts.amazonaws.com"], ThumbprintList=["6938fd4d98bab03faadb97b34396831e3780aea1"])
iam.create_role(RoleName="github-deploy", AssumeRolePolicyDocument=doc({"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{me}:oidc-provider/token.actions.githubusercontent.com"},
                "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}))
iam.put_role_policy(RoleName="github-deploy", PolicyName="deploy", PolicyDocument=doc(allow("ecs:*")))
iam.update_account_password_policy(MinimumPasswordLength=8)


# Storage.
def bucket(name, tags=None, block=True):
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": "eu-central-1"})
    if tags:
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]})
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={k: block for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})


bucket("lab-customer-data", {"owner": "data-team", "critical": "yes"})
s3.put_object(Bucket="lab-customer-data", Key="exports/customers-2026.csv", Body=(
    "id,name,email,phone,iban\n" + "".join(f"{i},Person {i},person{i}@customer-mail.example,+49 30 9018{i:04d},DE89370400440532013000\n" for i in range(1, 60))).encode())
s3.put_object(Bucket="lab-customer-data", Key="readme.txt", Body=b"Exports of the shop, once a week.\n")
bucket("lab-website", block=False)
s3.put_bucket_policy(Bucket="lab-website", Policy=doc({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::lab-website/*"},
                                                     {"Effect": "Allow", "Principal": "*", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::lab-website"}))
s3.put_object(Bucket="lab-website", Key="index.html", Body=b"<h1>Hello</h1>")
bucket("lab-uploads", block=False)
s3.put_bucket_acl(Bucket="lab-uploads", ACL="public-read-write")
bucket("lab-dropbox", block=False)
s3.put_bucket_policy(Bucket="lab-dropbox", Policy=doc({"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::lab-dropbox/*"}))
bucket("lab-reports")
s3.put_object(Bucket="lab-reports", Key="q3.txt", Body=b"nothing personal in here\n")

# Networks and servers.
vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]]


def group(name, *rules):
    g = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=g, IpPermissions=list(rules))
    return g


def port(a, b=None, cidr="0.0.0.0/0", proto="tcp"):
    r = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}]}
    return r if proto == "-1" else {**r, "FromPort": a, "ToPort": b or a}


web = group("web", port(443), port(22))
office = group("office-only", port(22, cidr="203.0.113.0/24"))
wide = group("everything", port(0, proto="-1"))
db = group("shop-db", port(5432), {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": web}]})
image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
server = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[web], IamInstanceProfile={"Name": "web-server"},
                           MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
                           TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "shop-web"}, {"Key": "owner", "Value": "web-team"}]}])["Instances"][0]["InstanceId"]
ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[office], MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
                  TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "office-tool"}]}])
volume = ec2.create_volume(AvailabilityZone="eu-central-1a", Size=8, Encrypted=False)["VolumeId"]
snap = ec2.create_snapshot(VolumeId=volume, Description="before the update")["SnapshotId"]
ec2.modify_snapshot_attribute(SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"])
rds.create_db_instance(DBInstanceIdentifier="shop-db", Engine="postgres", DBInstanceClass="db.t3.micro", MasterUsername="shop", MasterUserPassword="Lab-Password-1", AllocatedStorage=20, PubliclyAccessible=True,
                       StorageEncrypted=False, BackupRetentionPeriod=0, VpcSecurityGroupIds=[db], Tags=[{"Key": "critical", "Value": "yes"}, {"Key": "owner", "Value": "data-team"}])
elb = client("elbv2")
lb = elb.create_load_balancer(Name="shop", Subnets=subnets[:2], SecurityGroups=[web], Scheme="internet-facing")["LoadBalancers"][0]["LoadBalancerArn"]
tg = elb.create_target_group(Name="shop-web", Protocol="HTTP", Port=8080, VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
elb.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=443, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])
elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": server, "Port": 8080}])
classic = client("elb")
classic.create_load_balancer(LoadBalancerName="old-shop", Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 8081}], Subnets=subnets[:1], SecurityGroups=[wide])
classic.register_instances_with_load_balancer(LoadBalancerName="old-shop", Instances=[{"InstanceId": server}])

# Keys, secrets, programs and clusters.
client("kms").create_key(Description="customer files")
client("secretsmanager").create_secret(Name="shop/payment", SecretString="lab-only", Tags=[{"Key": "critical", "Value": "yes"}])
iam.create_role(RoleName="resize", AssumeRolePolicyDocument=trust({"Service": "lambda.amazonaws.com"}))
iam.put_role_policy(RoleName="resize", PolicyName="all", PolicyDocument=doc(allow("*")))
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("main.py", "def handler(event, context):\n    return 'ok'\n")
lam = client("lambda")
lam.create_function(FunctionName="resize-image", Runtime="python3.12", Role=f"arn:aws:iam::{me}:role/resize", Handler="main.handler", Code={"ZipFile": buf.getvalue()})
lam.create_function_url_config(FunctionName="resize-image", AuthType="NONE")
client("eks").create_cluster(name="shop", roleArn=f"arn:aws:iam::{me}:role/web-server", resourcesVpcConfig={"subnetIds": subnets[:2], "endpointPublicAccess": True})
print("ready", me, server)
