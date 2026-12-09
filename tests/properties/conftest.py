from hypothesis import HealthCheck, settings

settings.register_profile(
    "drystone-properties",
    derandomize=True,
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("drystone-properties")
