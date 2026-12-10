"""Dedicated configuration reads. Never fetch code, images or referenced secrets."""

from drystone.collect.aws._credential_reads import (
    InvalidCredentialSource,
    boot_markers,
    collect_source,
    distinct,
    identifier,
    mapping,
    markers,
    rows,
)
from drystone.collect.base import Collector


def _named_values(items, resource, path):
    found = []
    for i, (name, value) in enumerate(items):
        if not isinstance(name, str) or not name:
            raise InvalidCredentialSource
        # When a marker cannot safely include the field name, retain its ordinal.
        for mark in markers(resource, name, value, path=path, hint_field=name):
            if isinstance(mark, dict) and "field" not in mark["location"]:
                mark["location"]["field_index"] = i
            found.append(mark)
    return found


def _env(row, *, resource, parent, member="environment", typed=False):
    pairs = []
    for variable in rows(row, member, optional=True):
        variable = mapping(variable)
        if typed:
            kind = variable.get("type")
            if kind in ("PARAMETER_STORE", "SECRETS_MANAGER"):
                continue
            if kind != "PLAINTEXT":
                raise InvalidCredentialSource
        pairs.append((variable.get("name"), variable.get("value")))
    return _named_values(pairs, resource, f"{parent}.{member}")


def _functions(read):
    client = read.client
    seen = set()

    def locator(row):
        row = mapping(row)
        arn = identifier(row.get("FunctionArn"))
        version = row.get("Version")
        if version == "$LATEST":
            return arn.removesuffix(":$LATEST")
        if not isinstance(version, str) or not version.isascii() or not version.isdecimal():
            raise InvalidCredentialSource
        return arn.removesuffix(f":{version}") + f":{version}"

    def listing(page):
        return [distinct(locator(row), seen) for row in rows(page, "Functions")], []

    def environment(page, resource):
        if locator(page) != resource:
            raise InvalidCredentialSource
        env = mapping(page.get("Environment", {}))
        if "Error" in env:
            raise InvalidCredentialSource
        variables = mapping(env.get("Variables", {}))
        return None, _named_values(variables.items(), resource, "Environment.Variables")

    for functions in read.pages(
        "ListFunctions",
        lambda **kw: client.list_functions(**kw),
        listing,
        "Marker",
        "NextMarker",
        FunctionVersion="ALL",
    ):
        for arn in functions:
            read.call(
                "GetFunctionConfiguration",
                lambda **kw: client.get_function_configuration(**kw),
                lambda page, arn=arn: environment(page, arn),
                FunctionName=arn,
            )


def _instances(read):
    client = read.client
    seen = set()

    def listing(page):
        return [
            distinct(identifier(mapping(instance).get("InstanceId")), seen)
            for reservation in rows(page, "Reservations")
            for instance in rows(mapping(reservation), "Instances")
        ], []

    def attribute(page, instance):
        if page.get("InstanceId") != instance:
            raise InvalidCredentialSource
        user_data = mapping(page.get("UserData", {}))
        return None, boot_markers(instance, user_data["Value"]) if "Value" in user_data else []

    for instances in read.pages(
        "DescribeInstances",
        lambda **kw: client.describe_instances(**kw),
        listing,
        "NextToken",
    ):
        for instance in instances:
            read.call(
                "DescribeInstanceAttribute",
                lambda **kw: client.describe_instance_attribute(**kw),
                lambda page, instance=instance: attribute(page, instance),
                InstanceId=instance,
                Attribute="userData",
            )


def _templates(read):
    client = read.client
    templates = set()

    def listing(page):
        return [
            distinct(identifier(mapping(row).get("LaunchTemplateId")), templates)
            for row in rows(page, "LaunchTemplates")
        ], []

    def version_page(page, template, seen):
        found = []
        for row in rows(page, "LaunchTemplateVersions"):
            row = mapping(row)
            version = row.get("VersionNumber")
            if type(version) is not int or version <= 0:
                raise InvalidCredentialSource
            distinct(version, seen)
            if row.get("LaunchTemplateId", template) != template:
                raise InvalidCredentialSource
            config = mapping(row.get("LaunchTemplateData"))
            if "UserData" in config:
                found.extend(boot_markers(f"{template}:{version}", config["UserData"]))
        return None, found

    for batch in read.pages(
        "DescribeLaunchTemplates",
        lambda **kw: client.describe_launch_templates(**kw),
        listing,
        "NextToken",
    ):
        for template in batch:
            versions = set()
            for _ in read.pages(
                "DescribeLaunchTemplateVersions",
                lambda **kw: client.describe_launch_template_versions(**kw),
                lambda page, template=template, versions=versions: version_page(
                    page, template, versions
                ),
                "NextToken",
                LaunchTemplateId=template,
            ):
                pass
            if not versions:
                raise InvalidCredentialSource


def _tasks(read):
    client = read.client
    seen = set()

    def listing(page):
        return [distinct(identifier(arn), seen) for arn in rows(page, "taskDefinitionArns")], []

    def definition(page, arn):
        row = mapping(page.get("taskDefinition"))
        if row.get("taskDefinitionArn") != arn:
            raise InvalidCredentialSource
        return None, [
            mark
            for i, container in enumerate(rows(row, "containerDefinitions"))
            for mark in _env(mapping(container), resource=arn, parent=f"containerDefinitions[{i}]")
        ]

    for status in ("ACTIVE", "INACTIVE", "DELETE_IN_PROGRESS"):
        for batch in read.pages(
            "ListTaskDefinitions",
            lambda **kw: client.list_task_definitions(**kw),
            listing,
            "nextToken",
            status=status,
        ):
            for arn in batch:
                read.call(
                    "DescribeTaskDefinition",
                    lambda **kw: client.describe_task_definition(**kw),
                    lambda page, arn=arn: definition(page, arn),
                    taskDefinition=arn,
                )


def _batch_env(row, arn, prefix=""):
    found = []
    for member in ("containerProperties", "container"):
        if member in row:
            found.extend(_env(mapping(row[member]), resource=arn, parent=prefix + member))
    if "ecsProperties" in row:
        for i, task in enumerate(rows(mapping(row["ecsProperties"]), "taskProperties")):
            for j, container in enumerate(rows(mapping(task), "containers")):
                found.extend(
                    _env(
                        mapping(container),
                        resource=arn,
                        parent=f"{prefix}ecsProperties.taskProperties[{i}].containers[{j}]",
                    )
                )
    if "eksProperties" in row:
        pod = mapping(mapping(row["eksProperties"]).get("podProperties"))
        for group in ("containers", "initContainers"):
            for i, container in enumerate(rows(pod, group, optional=True)):
                found.extend(
                    _env(
                        mapping(container),
                        resource=arn,
                        parent=f"{prefix}eksProperties.podProperties.{group}[{i}]",
                        member="env",
                    )
                )
    return found


def _jobs(read):
    client = read.client
    seen = set()

    def definitions(page):
        found = []
        for row in rows(page, "jobDefinitions"):
            row = mapping(row)
            arn = distinct(identifier(row.get("jobDefinitionArn")), seen)
            found.extend(
                _named_values(mapping(row.get("parameters", {})).items(), arn, "parameters")
            )
            found.extend(_batch_env(row, arn))
            if "nodeProperties" in row:
                for i, node in enumerate(
                    rows(mapping(row["nodeProperties"]), "nodeRangeProperties")
                ):
                    found.extend(
                        _batch_env(mapping(node), arn, f"nodeProperties.nodeRangeProperties[{i}].")
                    )
        return None, found

    for status in ("ACTIVE", "INACTIVE"):
        for _ in read.pages(
            "DescribeJobDefinitions",
            lambda **kw: client.describe_job_definitions(**kw),
            definitions,
            "nextToken",
            status=status,
        ):
            pass


def _projects(read):
    client = read.client
    seen = set()

    def listing(page):
        for name in rows(page, "projects"):
            distinct(identifier(name), seen)
        return None, []

    def projects(page, batch):
        found, returned = [], set()
        if rows(page, "projectsNotFound", optional=True):
            raise InvalidCredentialSource
        for row in rows(page, "projects"):
            row = mapping(row)
            name = distinct(identifier(row.get("name")), returned)
            if name not in batch:
                raise InvalidCredentialSource
            found.extend(
                _env(
                    mapping(row.get("environment")),
                    resource=name,
                    parent="environment",
                    member="environmentVariables",
                    typed=True,
                )
            )
        if returned != set(batch):
            raise InvalidCredentialSource
        return None, found

    for _ in read.pages(
        "ListProjects", lambda **kw: client.list_projects(**kw), listing, "nextToken"
    ):
        pass
    names = sorted(seen)
    for start in range(0, len(names), 100):
        batch = names[start : start + 100]
        read.call(
            "BatchGetProjects",
            lambda **kw: client.batch_get_projects(**kw),
            lambda page, batch=batch: projects(page, batch),
            names=batch,
        )


def _stacks(read):
    client = read.client
    seen = set()

    def stacks(page):
        found = []
        for row in rows(page, "Stacks"):
            row = mapping(row)
            arn = distinct(identifier(row.get("StackId")), seen)
            params = []
            for param in rows(row, "Parameters", optional=True):
                param = mapping(param)
                value = param.get("ParameterValue")
                if not isinstance(value, str) or value == "****":
                    raise InvalidCredentialSource  # NoEcho is returned masked.
                if value.startswith("{{resolve:") or "ResolvedValue" in param:
                    continue  # Do not scan dereferenced values.
                params.append((param.get("ParameterKey"), value))
            found.extend(_named_values(params, arn, "Parameters"))
        return None, found

    for _ in read.pages(
        "DescribeStacks", lambda **kw: client.describe_stacks(**kw), stacks, "NextToken"
    ):
        pass


SOURCES = {
    "lambda/credential_markers": (
        _functions,
        ("lambda:ListFunctions", "lambda:GetFunctionConfiguration"),
    ),
    "ec2/instance_credential_markers": (
        _instances,
        ("ec2:DescribeInstances", "ec2:DescribeInstanceAttribute"),
    ),
    "ec2/template_credential_markers": (
        _templates,
        ("ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions"),
    ),
    "ecs/credential_markers": (_tasks, ("ecs:ListTaskDefinitions", "ecs:DescribeTaskDefinition")),
    "batch/credential_markers": (_jobs, ("batch:DescribeJobDefinitions",)),
    "codebuild/credential_markers": (
        _projects,
        ("codebuild:ListProjects", "codebuild:BatchGetProjects"),
    ),
    "cloudformation/credential_markers": (_stacks, ("cloudformation:DescribeStacks",)),
}


class WorkloadCredentialMarkersCollector(Collector):
    def __init__(self, key):
        self.key = key
        self.service = key.replace("/", "_")
        self.read_source, actions = SOURCES[key]
        self.produces = {key: actions}

    def collect(self, ctx):
        for region in ctx.regions:
            yield collect_source(
                ctx,
                region=region,
                key=self.key,
                actions=self.produces[self.key],
                scan=self.read_source,
            )


def workload_credential_collectors():
    return (WorkloadCredentialMarkersCollector(key) for key in SOURCES)
