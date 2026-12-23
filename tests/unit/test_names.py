"""Acceptance row 2 of TwConnect: the pipeline record, the twin's name and its states."""

import dataclasses
import logging
import tomllib

import pytest

from HydrologicalTwinBetaSeries import names
from HydrologicalTwinBetaSeries.names import (
    NAME_PATTERN,
    PIPELINE_TOML,
    PipelineRecord,
    TwinName,
    TwinNameError,
    TwinState,
)

HTBS = {
    "name": "HydrologicalTwinBetaSeries",
    "alias": "htbs",
    "prefix": "ht",
    "owner": "flipoyo@github",
    "state": "",
    "default_branch": "HT-BETA",
    "fallback_branch": "main",
    "gate": "MOLO1",
    "transfer": "gitlab:htas1",
    "secrets": "github:flipoyo/adminSys-secrets",
    "gate_address": "141.95.64.239",
}
KEYS = list(HTBS)


def _record(**changes: object) -> PipelineRecord:
    return PipelineRecord.from_dict({**HTBS, **changes})


def _write(path, text: str):
    path.write_text(text, encoding="utf-8")
    return path


# --- the module ---------------------------------------------------------------


def test_all_lists_the_frozen_names():
    assert names.__all__ == [
        "NAME_PATTERN",
        "PIPELINE_TOML",
        "PipelineRecord",
        "TwinName",
        "TwinNameError",
        "TwinState",
    ]


def test_twin_name_error_is_a_value_error():
    assert issubclass(TwinNameError, ValueError)


def test_pipeline_toml_is_the_repository_config():
    assert PIPELINE_TOML.name == "pipeline.toml"
    assert PIPELINE_TOML.parent.name == ".config"
    assert (PIPELINE_TOML.parents[1] / "pyproject.toml").is_file()


@pytest.mark.parametrize("good", ["synthcase", "a", "a1b2", "ht"])
def test_name_pattern_accepts(good):
    assert NAME_PATTERN.fullmatch(good)


@pytest.mark.parametrize("bad", ["", "1a", "Synthcase", "synth-case", "synth_case", "synth case"])
def test_name_pattern_refuses(bad):
    assert not NAME_PATTERN.fullmatch(bad)


# --- PipelineRecord: HTBS's own record ------------------------------------------


def test_load_reads_htbs_pipeline_toml():
    record = PipelineRecord.load()
    assert record.to_dict() == HTBS
    assert record.released is False


def test_pipeline_toml_parses_to_exactly_the_record():
    with PIPELINE_TOML.open("rb") as stream:
        assert tomllib.load(stream) == HTBS


def test_load_with_a_path(tmp_path):
    path = _write(tmp_path / "pipeline.toml", PIPELINE_TOML.read_text(encoding="utf-8"))
    assert PipelineRecord.load(path) == PipelineRecord.load()


def test_from_toml_logs_the_load(tmp_path, caplog):
    path = _write(tmp_path / "pipeline.toml", PIPELINE_TOML.read_text(encoding="utf-8"))
    with caplog.at_level(logging.INFO, logger=names.__name__):
        PipelineRecord.from_toml(path)
    assert any(r.levelno == logging.INFO and "loaded" in r.getMessage() for r in caplog.records)


# --- PipelineRecord: from_dict and from_toml refuse -----------------------------


@pytest.mark.parametrize("key", KEYS)
def test_from_dict_refuses_a_missing_key(key):
    data = {k: v for k, v in HTBS.items() if k != key}
    with pytest.raises(TwinNameError, match=key):
        PipelineRecord.from_dict(data)


def test_from_dict_refuses_an_unknown_key():
    with pytest.raises(TwinNameError, match="extra"):
        PipelineRecord.from_dict({**HTBS, "extra": "x"})


def test_from_dict_refuses_a_non_mapping():
    with pytest.raises(TwinNameError):
        PipelineRecord.from_dict(["name", "alias"])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("name", ""),
        ("name", "1Project"),
        ("name", "Hydro-Twin"),
        ("alias", "HTBS"),
        ("alias", "ht-bs"),
        ("alias", ""),
        ("prefix", "Ht"),
        ("prefix", "h t"),
        ("prefix", "1ht"),
        ("owner", "flipoyo"),
        ("owner", "flipoyo@GitHub"),
        ("owner", "@github"),
        ("owner", "-flipoyo@github"),
        ("state", "1.0.0"),
        ("state", "-tag"),
        ("state", "tag with space"),
        ("default_branch", ""),
        ("default_branch", "-x"),
        ("default_branch", "HT BETA"),
        ("fallback_branch", ""),
        ("fallback_branch", ".main"),
    ],
)
def test_from_dict_refuses_a_bad_field(key, value):
    with pytest.raises(TwinNameError, match=key):
        _record(**{key: value})


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("value", [None, 1, True, ["x"]])
def test_from_dict_refuses_a_non_string_field(key, value):
    with pytest.raises(TwinNameError, match=key):
        _record(**{key: value})


def test_the_constructor_checks_too():
    with pytest.raises(TwinNameError, match="alias"):
        PipelineRecord(**{**HTBS, "alias": "HTBS"})


def test_from_toml_refuses_a_missing_file(tmp_path):
    with pytest.raises(TwinNameError, match="cannot be read"):
        PipelineRecord.from_toml(tmp_path / "absent.toml")


def test_from_toml_refuses_bad_toml(tmp_path):
    path = _write(tmp_path / "pipeline.toml", 'name = "unterminated\n')
    with pytest.raises(TwinNameError, match="not TOML"):
        PipelineRecord.from_toml(path)


def test_from_toml_refuses_an_unknown_key(tmp_path):
    text = PIPELINE_TOML.read_text(encoding="utf-8") + 'extra = "x"\n'
    with pytest.raises(TwinNameError, match="extra"):
        PipelineRecord.from_toml(_write(tmp_path / "pipeline.toml", text))


def test_from_toml_refuses_a_missing_key(tmp_path):
    text = "\n".join(
        line
        for line in PIPELINE_TOML.read_text(encoding="utf-8").splitlines()
        if not line.startswith("owner")
    )
    with pytest.raises(TwinNameError, match="owner"):
        PipelineRecord.from_toml(_write(tmp_path / "pipeline.toml", text))


def test_from_toml_refuses_a_bad_type(tmp_path):
    text = PIPELINE_TOML.read_text(encoding="utf-8").replace('prefix = "ht"', "prefix = 1")
    with pytest.raises(TwinNameError, match="prefix"):
        PipelineRecord.from_toml(_write(tmp_path / "pipeline.toml", text))


# --- PipelineRecord: to_dict, released, branch ----------------------------------


def test_to_dict_keeps_the_order():
    assert list(_record().to_dict()) == [
        "name",
        "alias",
        "prefix",
        "owner",
        "state",
        "default_branch",
        "fallback_branch",
        "gate",
        "transfer",
        "secrets",
        "gate_address",
    ]


def test_to_dict_round_trips():
    record = _record(state="ht-synthcase-1")
    assert PipelineRecord.from_dict(record.to_dict()) == record


def test_released():
    assert _record().released is False
    assert _record(state="ht-synthcase-1").released is True
    assert _record(state="v1.0.0").released is True


def test_the_record_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        _record().state = "v1"  # type: ignore[misc]


def test_branch_gives_the_default():
    assert _record().branch({"HT-BETA", "main"}) == "HT-BETA"
    assert _record().branch(["HT-BETA"]) == "HT-BETA"


def test_branch_falls_back_to_main():
    assert _record().branch({"main", "other"}) == "main"
    assert _record().branch(("main",)) == "main"


def test_branch_raises_when_neither_exists():
    with pytest.raises(TwinNameError, match="HT-BETA") as caught:
        _record().branch({"other"})
    assert "main" in str(caught.value)
    with pytest.raises(TwinNameError):
        _record().branch(())


# --- TwinName --------------------------------------------------------------------


def test_twin_name_gives_tw():
    twin = TwinName(PipelineRecord.load(), "synthcase")
    assert twin.tw == "ht-synthcase"
    assert twin.name == "synthcase"


@pytest.mark.parametrize(
    "bad", ["", "Synthcase", "1synthcase", "synth-case", "synth_case", "synth case", "ht/x"]
)
def test_twin_name_refuses_a_bad_name(bad):
    with pytest.raises(TwinNameError, match="NAME"):
        TwinName(_record(), bad)


@pytest.mark.parametrize("bad", [None, 1, b"synthcase"])
def test_twin_name_refuses_a_non_string(bad):
    with pytest.raises(TwinNameError, match="NAME"):
        TwinName(_record(), bad)  # type: ignore[arg-type]


def test_twin_name_refuses_a_non_record():
    with pytest.raises(TwinNameError, match="record"):
        TwinName(HTBS, "synthcase")  # type: ignore[arg-type]


def test_twin_name_state_gives_a_twin_state():
    twin = TwinName(_record(), "synthcase")
    assert twin.state(1) == TwinState(twin, 1)


# --- TwinState -------------------------------------------------------------------


def test_twin_state_gives_twx_and_gts():
    state = TwinName(PipelineRecord.load(), "synthcase").state(1)
    assert state.twx == "synthcase-1"
    assert state.gts == "ht-synthcase-1.gts"


@pytest.mark.parametrize("bad", [0, -1, -100])
def test_twin_state_refuses_i_below_one(bad):
    with pytest.raises(TwinNameError, match=">= 1"):
        TwinState(TwinName(_record(), "synthcase"), bad)


@pytest.mark.parametrize("bad", [True, False])
def test_twin_state_refuses_a_bool(bad):
    with pytest.raises(TwinNameError, match="integer"):
        TwinName(_record(), "synthcase").state(bad)


@pytest.mark.parametrize("bad", [1.0, "1", None])
def test_twin_state_refuses_a_non_integer(bad):
    with pytest.raises(TwinNameError, match="integer"):
        TwinName(_record(), "synthcase").state(bad)  # type: ignore[arg-type]


def test_twin_state_refuses_a_non_twin():
    with pytest.raises(TwinNameError, match="twin"):
        TwinState("synthcase", 1)  # type: ignore[arg-type]


def test_next_gives_i_plus_one():
    first = TwinName(_record(), "synthcase").state(1)
    second = first.next()
    assert second.i == 2
    assert second.twin == first.twin
    assert second.twx == "synthcase-2"
    assert second.gts == "ht-synthcase-2.gts"
    assert first.i == 1
    assert second.next().next().gts == "ht-synthcase-4.gts"


def test_there_is_no_way_down():
    state = TwinName(_record(), "synthcase").state(3)
    assert not any(hasattr(state, name) for name in ("previous", "prev", "down", "set"))
    with pytest.raises(dataclasses.FrozenInstanceError):
        state.i = 2  # type: ignore[misc]


# --- PipelineRecord: the default GATE and the transfer (the KYC of TwConnect) ---


def test_htbs_record_names_MOLO1_and_htas1():
    record = PipelineRecord.load()
    assert (record.prefix, record.gate, record.transfer) == ("ht", "MOLO1", "gitlab:htas1")
    assert record.gate_alias == "MOLO1"
    assert record.transfer_repository("synthcase") == "gitlab:htas1/ht-synthcase"


@pytest.mark.parametrize("bad", ["", "molo1", "MOLO-1", "1MOLO"])
def test_gate_must_be_an_adminsys_host_name(bad):
    with pytest.raises(TwinNameError, match="gate"):
        _record(gate=bad)


@pytest.mark.parametrize("bad", ["", "htas1", "bitbucket:htas1", "github:", "gitlab:htas1/x"])
def test_transfer_must_be_provider_and_owner(bad):
    with pytest.raises(TwinNameError, match="transfer"):
        _record(transfer=bad)


def test_transfer_repository_refuses_a_bad_name():
    with pytest.raises(TwinNameError):
        _record().transfer_repository("Bad")


@pytest.mark.parametrize("bad", ["", "flipoyo/adminSys-secrets", "github:flipoyo", "bitbucket:a/b", "github:a/b/c"])
def test_secrets_must_be_provider_owner_and_repository(bad):
    with pytest.raises(TwinNameError, match="secrets"):
        _record(secrets=bad)


def test_htbs_record_names_adminsys_secrets():
    assert PipelineRecord.load().secrets == "github:flipoyo/adminSys-secrets"
