from datetime import datetime, timedelta, timezone

import pytest

from uuiddoctor.core import generate, inspect, render, render_batch

V1 = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"  # DNS namespace UUID
V3 = "6ba7b811-9dad-31d1-80b4-00c04fd430c8"
V4 = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
V5 = "6ba7b812-9dad-51d1-80b4-00c04fd430c8"
V6 = "1ec9414c-232a-6b00-b3c8-9f6bdeced846"  # RFC 9562 example
V7 = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"  # RFC 9562 example
NIL = "00000000-0000-0000-0000-000000000000"
MAX = "ffffffff-ffff-ffff-ffff-ffffffffffff"


def test_v4_valid_random():
    r = inspect(V4)
    assert r.valid and r.version == 4 and r.variant == "rfc9562"
    assert r.canonical == V4 and "random" in r.notes
    assert r.timestamp is None


def test_v1_extracts_timestamp_clock_and_node():
    r = inspect(V1)
    assert r.valid and r.version == 1
    assert r.timestamp == datetime(1998, 2, 4, 22, 13, 53, 151182, tzinfo=timezone.utc)
    assert r.clock_seq == 180
    assert r.node == "00c04fd430c8" and r.node_is_mac is True
    assert "node_mac" in r.notes


def test_v6_same_instant_as_rfc_v1_example():
    r = inspect(V6)
    assert r.valid and r.version == 6
    assert r.timestamp == datetime(2022, 2, 22, 19, 22, 22, tzinfo=timezone.utc)
    assert r.node == "9f6bdeced846" and r.node_is_mac is False  # multicast bit set
    assert "node_random" in r.notes


def test_v7_extracts_unix_ms():
    r = inspect(V7)
    assert r.valid and r.version == 7
    assert r.timestamp == datetime(2022, 2, 22, 19, 22, 22, tzinfo=timezone.utc)


def test_v3_v5_name_based_note():
    for value, version in [(V3, 3), (V5, 5)]:
        r = inspect(value)
        assert r.valid and r.version == version and "name_based" in r.notes
        assert r.timestamp is None


def test_v8_custom_and_v2():
    assert inspect("248a3964-73f3-8c00-8000-000000000001").version == 8
    assert "custom" in inspect("248a3964-73f3-8c00-8000-000000000001").notes
    assert inspect("6ba7b810-9dad-21d1-80b4-00c04fd430c8").version == 2


def test_nil_and_max():
    nil, mx = inspect(NIL), inspect(MAX)
    assert nil.valid and nil.kind == "nil" and nil.version is None
    assert mx.valid and mx.kind == "max"
    assert "Nil UUID" in render(nil) and "Max UUID" in render(mx)


def test_forms():
    r = inspect(V4)
    assert r.upper == V4.upper()
    assert r.braced == "{" + V4 + "}"
    assert r.urn == "urn:uuid:" + V4


def test_no_hyphens_valid_with_note():
    r = inspect(V4.replace("-", ""))
    assert r.valid and r.canonical == V4 and "no_hyphens" in r.notes


def test_braces_urn_uppercase_quotes_all_valid():
    assert inspect("{" + V4 + "}").valid
    assert "braces" in inspect("{" + V4 + "}").notes
    assert inspect("urn:uuid:" + V4).valid
    assert "urn_prefix" in inspect("urn:uuid:" + V4).notes
    upper = inspect(V4.upper())
    assert upper.valid and upper.canonical == V4 and "uppercase" in upper.notes
    assert inspect(f'"{V4}"').valid


def test_wrong_length_invalid():
    short = inspect(V4[:-1])
    assert not short.valid and "wrong_length" in short.problems
    assert "31 hex digits" in render(short)
    assert not inspect(V4 + "0").valid


def test_non_hex_invalid_names_characters():
    r = inspect("f47ac10b-58cc-4372-a567-0e02b2c3d47g")
    assert not r.valid and "non_hex" in r.problems
    assert "'g'" in render(r)


def test_hyphens_misplaced_invalid_but_fix_offered():
    r = inspect("f47ac10b5-8cc-4372-a567-0e02b2c3d479")
    assert not r.valid and "hyphens_misplaced" in r.problems
    assert r.canonical == V4
    assert "Fixed form: " + V4 in render(r)


def test_empty_and_garbage():
    assert not inspect("").valid
    assert not inspect("   ").valid
    assert not inspect("hello").valid
    assert not inspect("urn:isbn:123").valid
    assert not inspect("{" + V4).valid


def test_reserved_variant_and_unknown_version_warn_but_valid():
    ncs = inspect("f47ac10b-58cc-4372-0567-0e02b2c3d479")
    assert ncs.valid and ncs.variant == "ncs" and "variant_reserved" in ncs.notes
    future = inspect("f47ac10b-58cc-9372-a567-0e02b2c3d479")
    assert future.valid and future.version == 9 and "version_unknown" in future.notes


def test_future_timestamp_flagged():
    future_v7 = generate(7)
    # Rewrite the ms field to year 2100.
    ms = int(datetime(2100, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)
    doctored = f"{ms:012x}" + future_v7.replace("-", "")[12:]
    doctored = "-".join([doctored[:8], doctored[8:12], doctored[12:16],
                         doctored[16:20], doctored[20:]])
    assert "timestamp_future" in inspect(doctored).notes


def test_render_indonesian_and_timezones():
    text = render(inspect(V7), lang="id")
    assert "VALID" in text and "Versi 7" in text
    assert "2022-02-22 19:22:22 UTC" in text
    assert "2022-02-23 02:22:22 WIB" in text
    assert "2022-02-23 03:22:22 WITA" in text
    assert "2022-02-23 04:22:22 WIT" in text


def test_render_batch_summary():
    text = render_batch([inspect(V4), inspect("nope"), inspect(NIL)])
    assert "Summary: 2 valid, 1 invalid, 3 checked." in text
    assert "Summary" not in render_batch([inspect(V4)])


def test_to_dict_json_shape():
    data = inspect(V1).to_dict()
    assert data["valid"] is True and data["version"] == 1
    assert data["timestamp"]["WIB"].startswith("1998-02-05T05:13:53")
    assert data["node"] == "00c04fd430c8" and data["node_is_mac"] is True
    assert inspect("nope").to_dict()["canonical"] is None


@pytest.mark.parametrize("version", [1, 4, 6, 7])
def test_generate_roundtrip(version):
    value = generate(version)
    r = inspect(value)
    assert r.valid and r.version == version and r.variant == "rfc9562"


def test_generate_v7_timestamp_is_now_and_sorts():
    before = datetime.now(timezone.utc) - timedelta(seconds=2)
    first, second = generate(7), generate(7)
    r = inspect(first)
    assert r.timestamp is not None and before <= r.timestamp <= datetime.now(timezone.utc)
    assert first[:13] <= second[:13]  # ms prefix never goes backwards


def test_generate_v6_timestamp_is_now():
    r = inspect(generate(6))
    assert r.timestamp is not None
    assert abs((datetime.now(timezone.utc) - r.timestamp).total_seconds()) < 5


def test_generate_rejects_other_versions():
    with pytest.raises(ValueError):
        generate(3)
    with pytest.raises(ValueError):
        generate(5)
