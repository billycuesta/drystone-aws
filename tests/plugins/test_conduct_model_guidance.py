from pathlib import Path


def test_conduct_explains_model_changes_and_legitimate_verification():
    guide = Path(__file__).resolve().parents[2] / "plugins/drystone-audit/conduct.md"
    conduct = " ".join(guide.read_text(encoding="utf-8").split())
    assert "Do not use `/model` inside an audit session" in conduct
    assert "changes the global default" in conduct
    assert "To change models, end the session and relaunch with `drystone audit`" in conduct
    assert (
        "[Cyber Verification Program]"
        "(https://support.claude.com/en/articles/14604842-cyber-verification-program)"
    ) in conduct
    assert "the legitimate route for security work that trips the safeguards" in conduct
    assert "Do not retry or relaunch to get around a safeguard" in conduct
