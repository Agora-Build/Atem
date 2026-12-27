# Copying memory, skills and vaults into v0.20.0

v0.20.0 starts with a fresh profile, and the new Station with empty stores. `copy_knowledge.py`, beside this file, takes the memory, skills and vaults of v0.12.0 along, once. The export needs the old Station, since it runs `atem sync` first; the import needs the new one. This file and the script go once every host is on v0.20.0.

You need Python 3.9 or later and Git. Copy `copy_knowledge.py` to each host's home folder. The folders `~/atem-rehearsal` and `~/atem-copy` hold everything in plain text: an automatic backup of the home folder takes them along, so exclude them from it.

**While every host still runs v0.12.0**

1. On each host: `atem --version` must say 0.12.0. The *chosen host* is the one that counts the most valid facts (`atem memory status`, the line `Memories:`).
2. **Rehearse some days before.** It changes nothing but what `atem sync` changes. On every other host first, then on the chosen host:
   - other hosts: `python3 ~/copy_knowledge.py export ~/atem-rehearsal`
   - chosen host: `python3 ~/copy_knowledge.py export ~/atem-rehearsal --shared ~/Dev`
     (`~/Dev` is the folder with the checkouts; more folders or Git remotes can follow it: name the remotes of the projects that only other hosts have checked out)

   Never use `--shared` on two hosts: the second import would make every vault once more.

   Fix what it names (table below), then delete `~/atem-rehearsal`. If it says the keys are locked or a sync didn't finish: `atem cred unlock`, `atem sync`, then again.
3. **End all agent sessions on every host**: `atem agent list`, `atem agent stop <id>`, and any Claude Code or Codex you started yourself. Agents save on their own. From here until step 8, save nothing.
4. **Export**, the chosen host last, with the two commands of step 2 and `~/atem-copy` as the folder. Check the counts:
   - Every host: the facts exported, named, and "left to the host with --shared" add up to the valid facts it prints.
   - Chosen host: `atem vault list | grep -cE '^v-[A-Za-z0-9]{8}  '` is the vaults exported plus those named. A vault named `atem.repos` is Atem's own: it is neither exported nor named.
   - Other hosts: every skill in `atem skill list` is also in the chosen host's list, and so is every fact: compare what `atem memory list --all --full | grep -oE '^mem_[0-9a-z]+$' | sort` prints on each. A fact that only another host has is in no export: add it by hand after the import.
   - Every host named in "a machine fact of the host …" is one you exported on, or is gone.
5. **Copy every host's `~/atem-copy` to an encrypted disk** and open one of the copied `export.json` files to see that it is whole. The vaults are nowhere else in readable form.

**The upgrade**

6. Astation dumps or renames Station's old memory, skill and vault tables. Nothing is emptied. Wait for that before you go on.
7. **The chosen host first:** install v0.20.0 and run `atem pair`. The first time it refuses, because v0.12.0's runtime still runs, and prints the `kill` line that stops it: every agent session has ended (step 3), so run that line, then `atem pair` again. After it, at once
   `python3 ~/copy_knowledge.py import ~/atem-copy`
   Finish it before any other host pairs: go on only when each row it still names is one the table below says to do by hand. If it stops, run it again; it goes on where it was. Then each other host the same way, the import before any other `atem` command.
   On a host other people also log in to, do this when they aren't: the texts show in `ps` while the import runs.
8. **Check** with `atem memory list --all`, `atem skill list` and `atem vault list --all`. Add by hand what is "not placed" and you still want. Then start the agent sessions again.
9. **Keep for some weeks:** the `atem-copy` folders on the encrypted disk, `~/.config/atem.before-0.20` on each host (it also has the outdated facts), the v0.12.0 release, Station's dump, and the old Recovery Kit if you have one.
   - Copy each `imported.json` to the encrypted disk too: it has the new id of every old vault. Then delete `~/atem-copy` in the home folders.
   - Delete the folders on the encrypted disk only when nothing in them is still named: no row by the import, and every "not placed" row added by hand or not wanted.

**What to do with a named row.** An export is never written over: before "export again", delete the folder. For "by hand", the text is in `export.json` under `"not placed"`; add it after the import with `atem memory add '<text>' --scope host`, `--scope global` or `--repo <remote>`.

| It says | Do |
|---|---|
| Export: `a machine fact of the host X` | Export on X. If X is gone: by hand, on the host where it belongs |
| `no Git remote named for its project: NAME` | Add that project's remote after `--shared` and export again. For `(not known here yet)`, `atem memory list --all` on the host that saved it shows the name. A project without a remote has no scope in v0.20.0: by hand |
| `only this host has it, Station doesn't` | Station refused it, or it looked like a credential. A credential goes into Credentials; else by hand |
| `no unedited copy of it is installed` | Keep your edit: `atem skill add <its folder> --scope global` (a project's skill: `--scope project` in its checkout). Keep the saved version: delete the edited folder, `atem sync`. Then export again |
| `it doesn't open on this host` (a skill) | Take a host where it opens as the chosen one. If there is none, it is lost, or an earlier version has to do |
| `its summary can't be told apart` | Give the named vaults a summary of one line: `atem vault set-summary --vault-id ID --text '...'`. Then export again |
| `it changed while it was read` | Something still writes to that vault. End it, then export again |
| `its entries can't be told apart` | By hand: `atem vault read --vault-id ID` shows them |
| `the vaults: …` | One vault's summary doesn't open. If you know which, give it a new one with the command above and export again. If not, stop here and ask: without this no vault is copied |
| `the date it became valid can't be read` | By hand |
| Import: `looks like a credential` | Put the value into Credentials. It is never added here |
| `Station didn't take it` | Run the `atem memory rm` it names, then the import again. If it is named again, by hand in other words |
| `Station refused it, or one that differs only in case …` | Look with `atem memory list --all`. If it isn't there, by hand in other words |
| `it holds a zero byte` | By hand, without it |
| `too long for a command's argument` | A vault entry: write a shorter one over the stand-in with the command it names, then the import again. A fact: by hand, shorter |
| `there is one of this name already` (a skill) | Compare with `atem skill history NAME`. It may be the copy's own, from a run that was cut off |
