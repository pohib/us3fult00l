"""Public APTT package and command entry-point compatibility tests."""


def test_aptt_package_exposes_version_and_cli_entrypoint() -> None:
    import aptt
    from aptt.main import run as aptt_run
    from vre.main import run as legacy_run

    from vre import __version__

    assert aptt.__version__ == __version__
    assert aptt_run is legacy_run
