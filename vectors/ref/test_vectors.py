from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from blake3 import blake3

try:
    import jsonschema
except ImportError:
    jsonschema = None

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bit1
import gen
import git1
import port1
import transcript1


class GoldenVectors(unittest.TestCase):
    def test_blake3_official_length_vectors(self) -> None:
        vector = json.loads((gen.ROOT / "vectors/blake3/vectors.json").read_text())
        for item in vector["vectors"]:
            with self.subTest(length=item["length"]):
                data = bytes(index % 251 for index in range(item["length"]))
                self.assertEqual(blake3(data).hexdigest(), item["digest"])

    def test_transcript_reference_fixtures(self) -> None:
        fixture_dir = gen.ROOT / "vectors/transcript-1"
        valid_path = fixture_dir / "valid.json"
        transcript1.audit_file(valid_path)
        expected = json.loads((fixture_dir / "expected.json").read_text())
        for name, code in expected.items():
            with self.subTest(fixture=name):
                with self.assertRaises(transcript1.AuditError) as error:
                    transcript1.audit_file(fixture_dir / name)
                self.assertEqual(error.exception.code, code)

    def test_transcript_schema_is_closed(self) -> None:
        schema = json.loads(
            (gen.ROOT / "vectors/transcript-1/schema.json").read_text()
        )
        self.assertIs(schema["additionalProperties"], False)
        for definition in schema["$defs"].values():
            if definition.get("type") == "object":
                self.assertIs(definition["additionalProperties"], False)
        if jsonschema is not None:
            validator = jsonschema.Draft202012Validator(schema)
            directory = gen.ROOT / "vectors/transcript-1"
            for path in (directory / "valid.json", *directory.glob("negative-*.json")):
                with self.subTest(fixture=path.name):
                    self.assertTrue(validator.is_valid(json.loads(path.read_text())))

    def test_wire_schemas_are_closed_json_objects(self) -> None:
        for name in ("git-1", "bit-1", "port-1"):
            with self.subTest(system=name):
                schema = json.loads(
                    (gen.ROOT / "vectors" / name / "schema.json").read_text()
                )
                self.assertIs(schema["additionalProperties"], False)
                for definition in schema.get("$defs", {}).values():
                    if definition.get("type") == "object":
                        self.assertIs(definition["additionalProperties"], False)
        git_schema = json.loads(
            (gen.ROOT / "vectors" / "git-1" / "schema.json").read_text()
        )
        step_bytes = git_schema["$defs"]["step"]["properties"]["bytes"]
        self.assertEqual(step_bytes["minLength"], 216)
        self.assertEqual(step_bytes["maxLength"], 216)
        self.assertEqual(step_bytes["pattern"], "^67697431[0-9a-f]{208}$")
        for endpoint in ("src", "tgt"):
            self.assertEqual(
                git_schema["$defs"]["edge"]["properties"][endpoint]["minItems"], 1
            )

    def test_variable_string_validators_reject_trailing_newlines(self) -> None:
        vertex = {"id": "x\n", "rank": 0, "payload": "00" * 32}
        stamp = {
            "scope": "x\n",
            "payload": "00" * 32,
            "challenge": "11" * 32,
            "counter": 0,
            "bits": 0,
        }
        if jsonschema is not None:
            cases = (
                ("git-1", vertex),
                ("bit-1", stamp),
            )
            for name, instance in cases:
                schema = json.loads(
                    (gen.ROOT / "vectors" / name / "schema.json").read_text()
                )
                with self.subTest(system=name):
                    self.assertFalse(
                        jsonschema.Draft202012Validator(schema).is_valid(instance)
                    )
        else:
            with self.assertRaises(ValueError):
                git1.Vertex("x\n", 0, bytes(32))
            self.assertEqual(bit1.verify(stamp, 0, {bytes.fromhex("11" * 32)}, set()), "bad_stamp")

    def test_regenerated_files_match_byte_for_byte(self) -> None:
        for path, expected in gen.render_all().items():
            with self.subTest(path=path):
                self.assertEqual(path.read_bytes(), expected)

    def test_git_vector_laws_and_step_size(self) -> None:
        vector = json.loads((gen.ROOT / "vectors/git-1/vectors.json").read_text())
        self.assertEqual(vector["step"]["length"], 108)
        self.assertEqual(len(bytes.fromhex(vector["step"]["hex"])), 108)
        self.assertTrue(vector["step"]["hex"].startswith("67697431"))
        self.assertEqual(vector["delta_prev_reference"]["delta_contains_previous_vertex"], False)
        for law in ("associative", "commutative", "idempotent"):
            self.assertTrue(vector["join_laws"][law])
        self.assertEqual(
            [item["key_count"] for item in vector["trie_roots"]],
            [0, 1, 2, 5],
        )
        self.assertEqual(
            {item["code"] for item in vector["refusals"]},
            {
                "rank_violation",
                "empty_sources",
                "empty_targets",
                "unknown_vertex",
                "unsorted_or_dup",
                "rank_mismatch",
                "collision",
            },
        )
        hidden_duplicate = next(
            item
            for item in vector["refusals"]
            if item["case"] == "D4_unsorted_duplicate_before_join"
        )
        self.assertTrue(hidden_duplicate["same_eid"])
        self.assertEqual(
            hidden_duplicate["input_eids"][0],
            hidden_duplicate["input_eids"][1],
        )
        self.assertEqual(hidden_duplicate["code"], "unsorted_or_dup")

    def test_bit_stamps_verify_and_mint_minimal_counters(self) -> None:
        vector = json.loads((gen.ROOT / "vectors/bit-1/vectors.json").read_text())
        payload = bytes.fromhex(vector["payload"])
        challenge = bytes.fromhex(vector["challenge"])
        for item in vector["minted"]:
            stamp = item["stamp"]
            self.assertTrue(item["ok"])
            self.assertIsNone(
                bit1.verify(stamp, stamp["bits"], {challenge}, set())
            )
            self.assertEqual(
                bit1.leading_zero_bits(bytes.fromhex(item["work"])),
                bit1.leading_zero_bits(
                    bit1.work("edge.demo", payload, challenge, stamp["counter"])
                ),
            )
            if stamp["counter"] > 0:
                self.assertLess(
                    bit1.leading_zero_bits(
                        bit1.work(
                            "edge.demo", payload, challenge, stamp["counter"] - 1
                        )
                    ),
                    stamp["bits"],
                )
        self.assertEqual(
            {item["code"] for item in vector["refusals"]},
            {"bad_stamp", "weak_stamp", "stamp_mismatch", "stale_challenge"},
        )
        used = set()
        stamp = vector["minted"][0]["stamp"]
        self.assertIsNone(bit1.verify(stamp, stamp["bits"], {challenge}, used))
        self.assertEqual(
            bit1.verify(stamp, stamp["bits"], {challenge}, used),
            "stale_challenge",
        )

    def test_port_edges_union_join_heads_and_refusals(self) -> None:
        vector = json.loads((gen.ROOT / "vectors/port-1/vectors.json").read_text())
        self.assertEqual(len(bytes.fromhex(vector["edge_bytes_hex"])), 129)
        for law in ("associative", "commutative", "idempotent"):
            self.assertTrue(vector["union_laws"][law])
        for mode in ("cat", "max"):
            rows = vector["levels_raw"][mode]
            wires = vector["edges"][mode]
            edges = [
                port1.Edge(
                    bytes.fromhex(wire["src"]),
                    bytes.fromhex(wire["dst"]),
                    bytes.fromhex(wire["out"]),
                    bytes.fromhex(wire["iface"]),
                    wire["combine"],
                )
                for wire in wires
            ]
            levels = {
                bytes.fromhex(row["edge_id"]): bytes.fromhex(row["levels_hex"])
                for row in rows
            }
            pins = {bytes.fromhex(vector["iface"]): bytes.fromhex(vector["pin_blob_hex"])}
            head, joined = port1.join_cut(edges, levels, pins)
            self.assertEqual(head.hex(), vector["heads"][mode]["head"])
            self.assertEqual(joined.hex(), vector["heads"][mode]["levels_hex"])
        self.assertTrue(vector["matching_sender_weights"]["same_as_receiver_pin"])
        self.assertEqual(
            vector["matching_sender_weights"]["head"],
            vector["heads"]["cat"]["head"],
        )
        self.assertEqual(
            port1.sha256(bytes.fromhex(vector["pin_blob_hex"])).hex(),
            vector["iface"],
        )
        self.assertEqual(
            {item["code"] for item in vector["refusals"]},
            {"combine_conflict", "root_mismatch", "no_head"},
        )


if __name__ == "__main__":
    unittest.main()
