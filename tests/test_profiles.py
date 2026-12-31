"""Tests for grc_auditor.profiles: datastream/profile registry (pure), and that
grc-target-setup and the README name the same Ubuntu releases it does."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from grc_auditor import profiles


REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
BASH = shutil.which("bash")


def _target_setup(function, version):
    """Call one of grc-target-setup's functions; test mode skips the installer."""
    return subprocess.run(
        [BASH, "-c", 'source "$1" 2>/dev/null; "$2" "$3"', "_",
         os.path.join(REPO, "grc-target-setup"), function, version],
        env=dict(os.environ, GRC_TARGET_SETUP_TEST="1"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


def test_datastream_for_known_versions():
    assert profiles.datastream_for_version("20.04") == "ssg-ubuntu2004-ds.xml"
    assert profiles.datastream_for_version("22.04") == "ssg-ubuntu2204-ds.xml"
    assert profiles.datastream_for_version("24.04") == "ssg-ubuntu2404-ds.xml"


def test_datastream_for_unknown_version_is_none():
    assert profiles.datastream_for_version("16.04") is None
    # SSG's 18.04 content has one `cis` profile and never had the per-level
    # server profiles this tool scans with, so 18.04 is not scannable (ELI-1344).
    assert profiles.datastream_for_version("18.04") is None
    assert profiles.datastream_for_version("99.99") is None
    assert profiles.datastream_for_version("") is None


def test_datastream_for_point_release_normalizes_to_lts():
    # "22.04.3" -> "22.04"; quoted/padded versions are also normalized.
    assert profiles.datastream_for_version("22.04.3") == "ssg-ubuntu2204-ds.xml"
    assert profiles.datastream_for_version(' "20.04" ') == "ssg-ubuntu2004-ds.xml"


def test_datastream_path_default_dir():
    assert (
        profiles.datastream_path("22.04")
        == "/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml"
    )


def test_datastream_path_custom_dir_strips_trailing_slash():
    assert (
        profiles.datastream_path("20.04", "/opt/ssg/")
        == "/opt/ssg/ssg-ubuntu2004-ds.xml"
    )


def test_datastream_path_unknown_version_is_none():
    assert profiles.datastream_path("16.04") is None


def test_profile_id_levels_1_and_2():
    assert (
        profiles.profile_id(1)
        == "xccdf_org.ssgproject.content_profile_cis_level1_server"
    )
    assert (
        profiles.profile_id(2)
        == "xccdf_org.ssgproject.content_profile_cis_level2_server"
    )


def test_profile_id_invalid_level_raises():
    with pytest.raises(ValueError):
        profiles.profile_id(3)
    with pytest.raises(ValueError):
        profiles.profile_id(0)


def test_supported_versions_sorted():
    versions = profiles.supported_versions()
    assert versions == sorted(versions)
    assert versions == ["20.04", "22.04", "24.04"]


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_target_setup_picks_an_ssg_release_for_every_version_profiles_lists():
    # v0.1.77 is the last ComplianceAsCode release with ssg-ubuntu2004-ds.xml.
    picked = {v: _target_setup("ssg_release", v).stdout.strip()
              for v in profiles.supported_versions()}
    assert picked == {"20.04": "v0.1.77", "22.04": "latest", "24.04": "latest"}


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("version", ["16.04", "18.04", "26.04"])
def test_target_setup_refuses_a_version_profiles_does_not_list(version):
    assert profiles.datastream_for_version(version) is None
    res = _target_setup("ssg_release", version)
    assert res.returncode == 1
    assert res.stdout == ""
    assert "Ubuntu %s is not supported" % version in res.stderr
    assert "Supported: %s." % ", ".join(profiles.supported_versions()) in res.stderr


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("version_id", ["22.04", "22.04.3", "20.04.6", "24"])
def test_target_setup_reads_version_id_the_way_the_scanner_does(version_id):
    res = _target_setup("ubuntu_release", version_id)
    assert res.returncode == 0
    assert res.stdout.strip() == profiles.normalize_version(version_id)


def test_readme_lists_the_same_versions_as_profiles():
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
        readme = fh.read()
    assert "**Ubuntu** (%s)" % "/".join(profiles.supported_versions()) in readme
