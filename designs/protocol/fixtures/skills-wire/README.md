# Skill file vectors

These vectors cover a skill's files on the Station's skill routes (`/api/skills`,
`/api/skills/batch`, `/api/skills/version`). A row carries `files_encoding: "e1-text"`: each path is
its sealed `e1.` text, and each value its file's, or exactly `""` for an empty file, which is never
sealed. A missing or unknown `files_encoding` is refused with 400 `unsupported skill files encoding;
update Atem`, and malformed files with 400 `invalid skill files encoding`.

See `designs/memory-and-vault-scopes.md` for the fields a file is sealed to. These files sit in a
subdirectory because every top-level `*.json` in `designs/protocol/fixtures/` is an atem-session
scenario.

- **`skill-file-wire.json`** is Astation's vector, copied byte for byte from its commit `89a2d508`
  (SHA-256 `ceef7e9e428966d66e480272dd271e4ee547867a225e9fb5ec5dba109c8649b4`): a sealed row, and one
  with an empty file. Its payloads aren't valid ciphertext. Don't edit it: to move the pin, copy the
  file from Astation's new commit and change the hash here.
- **`atem-envelope.json`**: a real sealed path and file, with their plain text, fields and nonces,
  and a row that carries them (`wire_skill`), also with an empty file (`empty_file_wire_skill`).
- **`atem-large-file.json`**: 1 MiB of one line repeated, the SHA-256 of its sealed text and that
  text's size, 1.3334 times the file's. The budget is "skill files at most 1.4x raw on the wire".
- **`atem-rows.json`**: rows the host and the Station both accept, or both refuse, with the
  Station's 400 in `error`.

The key is `07` x 32 under kid `0123abcd`, the nonces are fixed, and no file holds account material.

Tests: `the_skill_file_transport_vectors_pass_unchanged` (`crates/atem-client/tests/rows.rs`) opens
and seals them with the shared core. `atems_row_vectors_are_read_and_stored_alike` and
`a_large_file_stays_within_the_wire_budget` (`src/memory/skill_wire_tests.rs`) read the rows as the
host does, beside the fake Station's own check.
