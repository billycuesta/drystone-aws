"""Read CodePipeline definitions and CodeBuild project settings by region."""

from drystone.audit.deployment_chain_archive import (
    ACTIONS,
    COLLECTOR,
    LIST_PIPELINES,
    LIST_PROJECTS,
    PIPELINES,
    PROJECTS,
    project_listing,
    project_pipeline,
    project_projects,
)
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.collect.aws.network_connections import entry
from drystone.collect.base import Collector


def _names(operation, pages):
    names, tokens = set(), set()
    for page in pages:
        _, rows, token = project_listing(operation, page)
        names.update(rows)
        if token is not None:
            if token in tokens:
                raise MalformedNetworkListing
            tokens.add(token)
    return sorted(names)


def _pipelines(ctx, region):
    client = ctx.client("codepipeline", region)
    names = _names(LIST_PIPELINES, client.get_paginator("list_pipelines").paginate())
    return [project_pipeline(client.get_pipeline(name=name), name) for name in names]


def _projects(ctx, region):
    client = ctx.client("codebuild", region)
    names = _names(LIST_PROJECTS, client.get_paginator("list_projects").paginate())
    projects = []
    for offset in range(0, len(names), 100):
        batch = names[offset : offset + 100]
        projects.extend(project_projects(client.batch_get_projects(names=batch), batch))
    return projects


class DeploymentChainCollector(Collector):
    service = COLLECTOR
    produces = ACTIONS

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, PIPELINES, self.produces[PIPELINES], _pipelines, ctx, region)
            yield entry(ctx, region, PROJECTS, self.produces[PROJECTS], _projects, ctx, region)
