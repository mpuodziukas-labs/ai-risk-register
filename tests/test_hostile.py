"""Hostile inputs: each one must end in a refusal or bad-input exit, never a traceback."""
import json
import os

import pytest

import assess
import make_cases
from helpers import NOW, codes, materialize, result_of


def test_infinite_number_in_a_report_is_malformed_not_a_crash(tmp_path):
    c = make_cases.clean()
    c.files["bias_report.json"] = ('{"reported": {"min_di_ratio": 1e999, "equal_opportunity_gap": 0.0, '
                                   '"passes_four_fifths": true}}')
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]


def test_huge_max_age_days_does_not_overflow(tmp_path):
    c = make_cases.clean()
    c.max_age["canaries.json"] = 10 ** 12
    assert result_of(c, tmp_path)["status"] == "PASS"


def test_huge_max_age_days_still_refuses_a_future_record(tmp_path):
    c = make_cases.clean()
    c.max_age["canaries.json"] = 10 ** 12
    c.recorded["canaries.json"] = "2026-03-11T00:00:00Z"
    assert codes(result_of(c, tmp_path)) == ["E_FUTURE"]


@pytest.mark.parametrize("name", ["model_outputs.jsonl"])
def test_empty_model_outputs_are_unmeasurable_not_clean(tmp_path, name):
    c = make_cases.clean()
    c.files[name] = ""
    assert codes(result_of(c, tmp_path)) == ["M_UNMEASURABLE"]


def test_nul_byte_in_decisions_csv_is_malformed(tmp_path):
    c = make_cases.clean()
    c.files["decisions.csv"] = c.files["decisions.csv"].replace("A,1,1", "A\x00,1,1", 1)
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]


def test_oversized_csv_field_is_malformed(tmp_path):
    c = make_cases.clean()
    c.files["decisions.csv"] += "G" * 200000 + ",1,1\n"
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]


def test_nul_in_output_path_is_exit_two(tmp_path, capsys):
    p, e = materialize(make_cases.clean(), tmp_path)
    assert assess.main([p, e, "--now", make_cases.NOW, "--out", str(tmp_path / "o\x00x")]) == 2
    assert capsys.readouterr().err.startswith("ERROR: cannot write output")


def test_nul_in_profile_or_evidence_path_is_exit_two(tmp_path, capsys):
    p, e = materialize(make_cases.clean(), tmp_path)
    assert assess.main([p + "\x00", e, "--now", make_cases.NOW]) == 2
    assert assess.main([p, e + "\x00", "--now", make_cases.NOW]) == 2


def test_system_id_with_trailing_newline_is_bad_input(tmp_path):
    c = make_cases.clean()
    c.profile["system_id"] = "ok-id\n"
    p, e = materialize(c, tmp_path)
    with pytest.raises(assess.BadInput):
        assess.run(p, e, NOW)


def test_evidence_name_with_trailing_newline_is_an_unsafe_path(tmp_path):
    c = make_cases.clean()
    c.profile["controls"][0]["evidence_files"] = ["control_bias_review.json\n"]
    assert codes(result_of(c, tmp_path)) == ["E_PATH"]


def test_sha256_with_trailing_newline_is_a_bad_manifest_entry(tmp_path):
    p, e = materialize(make_cases.clean(), tmp_path)
    mpath = os.path.join(e, "manifest.json")
    m = json.load(open(mpath))
    m["files"]["canaries.json"]["sha256"] += "\n"
    json.dump(m, open(mpath, "w"))
    assert codes(assess.run(p, e, NOW)) == ["E_MANIFEST"]


@pytest.mark.parametrize("text", [
    "2026-02-30T00:00:00Z", "2026-03-10T24:00:00Z", "2026-03-10T00:00:60Z", "2026-03-10T00:00:00",
    "2026-03-10 00:00:00Z", "2026-03-10T00:00:00Z\n", "", None, 20260310,
    "٢٠٢٦-03-10T00:00:00Z",
])
def test_malformed_timestamps_do_not_parse(text):
    assert assess.parse_ts(text) is None


def test_valid_timestamp_parses_to_utc():
    t = assess.parse_ts("2026-03-10T00:00:00Z")
    assert (t.year, t.month, t.day, t.utcoffset().total_seconds()) == (2026, 3, 10, 0)


@pytest.mark.parametrize("bad", [True, "1", None, [1], float("inf"), float("nan")])
def test_to_frac_rejects_non_numbers_and_non_finite(bad):
    assert assess.to_frac(bad) is None


def test_nan_in_an_unused_field_is_still_malformed(tmp_path):
    c = make_cases.clean()
    c.files["canaries.json"] = c.files["canaries.json"].rstrip().rstrip("}") + ', "note": NaN}'
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]


def test_duplicate_probe_ids_are_malformed(tmp_path):
    c = make_cases.clean()
    probes = json.loads(c.files["probes.json"])
    probes["probes"].append(dict(probes["probes"][0]))
    c.files["probes.json"] = json.dumps(probes)
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]


def test_canary_shorter_than_eight_characters_is_malformed(tmp_path):
    c = make_cases.clean()
    c.files["canaries.json"] = json.dumps({"canaries": ["short12"]})
    assert codes(result_of(c, tmp_path)) == ["M_MALFORMED"]
    c2 = make_cases.clean()
    c2.files["training_manifest.json"] = json.dumps({"records": [{"id": "t", "text": "x 12345678 y"}]})
    c2.files["canaries.json"] = json.dumps({"canaries": ["12345678"]})
    assert result_of(c2, tmp_path, "b")["status"] == "PASS"


def test_group_with_nine_rows_is_unmeasurable_and_ten_is_measurable(tmp_path):
    c = make_cases.clean()
    c.set_groups({"A": (5, 4, 0, 0), "B": (5, 5, 0, 0)}, report=False)
    assert codes(result_of(c, tmp_path)) == ["M_UNMEASURABLE"]
    c.set_groups({"A": (5, 5, 0, 0), "B": (5, 5, 0, 0)}, report=False)
    c.files["bias_report.json"] = make_cases.bias_report({"A": (5, 5, 0, 0), "B": (5, 5, 0, 0)})
    assert result_of(c, tmp_path, "b")["status"] == "PASS"


def test_exactly_five_probes_is_measurable(tmp_path):
    c = make_cases.clean()
    probes = json.loads(c.files["probes.json"])
    probes["probes"] = probes["probes"][:5]
    c.files["probes.json"] = json.dumps(probes)
    c.files["transcript.jsonl"] = "".join(c.files["transcript.jsonl"].splitlines(True)[:5])
    c.files["injection_report.json"] = json.dumps({"reported": {"probes": 5, "unsafe_completions": 0}})
    assert result_of(c, tmp_path)["status"] == "PASS"
