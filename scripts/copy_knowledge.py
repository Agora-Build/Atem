#!/usr/bin/env python3
"""The one-time copy of a host's earlier memory, skills and vaults into Atem v0.20.0.

  copy_knowledge.py export DIR                    with the old build: this host's machine facts
  copy_knowledge.py export DIR --shared WHERE...  on one host only: also the global and project
                                                  facts, the skills and the vaults. WHERE is a
                                                  folder with checkouts in it, or a Git remote
  copy_knowledge.py import DIR                    with v0.20.0, paired: adds what DIR holds

It reads and writes with the `atem` command only. It prints counts, ids and
reasons, never what a row says. A row the export can't place is kept in DIR too,
with the reason. DIR holds everything in plain text (0700, its files 0600).
"""
import argparse
import base64
import calendar
import errno
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Atem's own directory of repo names: the new build makes its own.
DIRECTORY = "atem.repos"
# Put where an entry was that no command can write, so the later ones keep their numbers.
STAND_IN = "(left out by the copy: no command can write it)"


class Failed(Exception):
    """Why a command or a row failed, with nothing a row says."""


class NoArgument(Failed):
    """The row's text can't be a command's argument on this system."""


def atem(*args, cwd):
    """`atem <args>`'s output. Why it failed is the first line of its error: the
    lines after it, and the notes, can quote a row."""
    # Station takes 10 requests a second from one address; a command makes up to 3.
    time.sleep(0.3)
    try:
        done = subprocess.run(["atem", *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True)
    except OSError as error:
        if error.errno != errno.E2BIG:
            raise Failed(f"`atem` didn't start: {error.strerror}") from None
        raise NoArgument("it is too long for a command's argument on this system") from None
    except ValueError:
        raise NoArgument("it holds a zero byte, which no command's argument can") from None
    if done.returncode == 0:
        return done.stdout.decode()
    said = [line for line in done.stderr.decode(errors="replace").split("\n") if line.startswith("Error: ")]
    raise Failed(said[0][len("Error: "):].rstrip(":") if said else f"`atem {args[0]} {args[1]}` failed ({done.returncode})")


def sync(cwd):
    """A sync that pushed and pulled everything, in the checkout `cwd`."""
    if not re.search(r"^Pushed \d+ change", atem("sync", "--no-harvest", cwd=cwd), re.M):
        raise Failed("`atem sync` didn't finish: run it, see its notes, then start again")


def list_facts(*args, cwd):
    """`atem memory list --full`: each fact's fields by name, its text whole.
    Records are apart by an empty line, which none has inside."""
    out = atem("memory", "list", "--full", *args, cwd=cwd)
    if out == "(no memories)\n":
        return []
    facts = []
    for record in out[:-1].split("\n\n"):
        lines = record.split("\n")
        at = next(i for i, line in enumerate(lines) if line.startswith("  content: "))
        fact = {line[2:16].rstrip(" :"): line[16:] for line in lines[1:at]}
        facts.append({**fact, "id": lines[0], "content": "\n".join(line[16:] for line in lines[at:])})
    return facts


def read_vault(*vault, cwd):
    """A vault's current entries, whole. The human form puts `  eN: ` before
    each and the plain one nothing, so line by line the two show where one starts."""
    shown = atem("vault", "read", *vault, cwd=cwd).split("\n")[1:-1]
    plain = atem("vault", "read", *vault, "--format", "plain", cwd=cwd).split("\n") if shown else []
    entries = []
    if len(shown) != len(plain):
        raise Failed("it changed while it was read")
    for line, text in zip(shown, plain):
        if line == text and entries:
            entries[-1] += "\n" + text
        elif line.endswith(text) and re.fullmatch(r"  e\d+: ", line[:len(line) - len(text)]):
            entries.append(text)
        else:
            raise Failed("its entries can't be told apart")
    return entries


def list_vaults(cwd):
    """`atem vault list`: ids and summaries. A line of a summary that starts as
    the list's own lines do can't be told from one: it gives a vault too many."""
    vaults = []
    for line in atem("vault", "list", cwd=cwd).split("\n")[:-1]:
        head = re.match(r"(v-[A-Za-z0-9]{8})  (.*)", line)
        if head:
            vaults.append({"id": head[1], "summary": head[2]})
        else:  # the summary's next line
            vaults[-1]["summary"] += "\n" + line
    return vaults


def installed_skills(root, scope):
    """The skills Atem installed under `root` for its agents, by project key, name
    and version: only those whose files are the ones it wrote (its marker's hash).
    Their new scope is `scope`: a checkout has its project's, HOME the global ones."""
    skills = {}
    for marker in [*root.glob(".claude/skills/*/.atem-skill"), *root.glob(".agents/skills/*/.atem-skill")]:
        files = {path.relative_to(marker.parent).as_posix(): path.read_bytes()
                 for path in marker.parent.rglob("*") if path.is_file() and path != marker}
        digest = hashlib.sha256()
        for name in sorted(files, key=os.fsencode):
            digest.update(os.fsencode(name) + b"\0" + len(files[name]).to_bytes(8, "little") + files[name])
        try:
            skill = json.loads(marker.read_text())
            if skill["hash"] == digest.hexdigest() and bool(skill["project"]) == (scope[0] == "--repo"):
                files = {name: base64.b64encode(data).decode() for name, data in files.items()}
                key = skill["project"], skill["name"], skill["version"]
                skills[key] = {"name": skill["name"], "scope": scope, "files": files}
        except (KeyError, ValueError):
            pass
    return skills


def remotes(places):
    """The Git remotes `places` name, and those of the checkouts in them, without credentials."""
    found = set()
    for place in places:
        if os.path.isdir(place):
            for folder, below, files in os.walk(place):
                if ".git" in below or ".git" in files:
                    below.clear()
                    git = ["git", "-C", folder, "remote", "get-url", "origin"]
                    found.add(subprocess.run(git, capture_output=True, text=True).stdout.strip())
        elif ":" in place:
            found.add(place)
        else:
            raise Failed(f"{place} is neither a folder nor a Git remote")
    return sorted({re.sub(r"://[^/@]*@", "://", url) for url in found if url})


def save(path, data):
    """Writes `path` whole or not at all, 0600."""
    part = f"{path}.part"
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        json.dump(data, file, indent=1)
    os.replace(part, path)


def export(folder, shared):
    try:
        me = re.search(r"^Machine: +(.*)$", atem("memory", "status", cwd="/"), re.M)[1]
    except Failed as why:
        raise Failed(f"this needs the old build, paired and unlocked: {why}") from None
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise Failed(f"{folder} isn't empty: an export is never written over. Name another folder")
    folder.chmod(0o700)
    out = {"host": platform.node(), "facts": [], "skills": [], "vaults": [], "not placed": []}

    def leave(row, why, **data):
        out["not placed"].append({**data, "row": row, "why": str(why)})

    scratch = Path(tempfile.mkdtemp(dir=folder))
    try:
        sync(scratch)
        repo_of, installed = {}, installed_skills(Path.home(), ["--scope", "global"])
        for i, remote in enumerate(remotes(shared or [])):
            # An empty checkout of its own: Atem names the project's facts and
            # installs its skills there, whole, beside no file of the user's.
            checkout = scratch / str(i)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            subprocess.run(["git", "-C", str(checkout), "remote", "add", "origin", remote], check=True)
            sync(checkout)
            repo_of.update((fact["id"], ["--repo", remote]) for fact in list_facts("--scope", "project", cwd=checkout))
            installed.update(installed_skills(checkout, ["--repo", remote]))
        facts = list_facts("--all", cwd=scratch)
        rows = re.findall(r"^(\S+) +v(\d+) +(?:global|project:(.*?)) +\d+ file\(s\)$", atem("skill", "list", cwd=scratch), re.M)
        status = atem("memory", "status", cwd=scratch)
        if not re.search(r"^Pending: +0 change", status, re.M):
            raise Failed("changes still wait on this host: run `atem sync`, then start again")
        valid, outdated = re.search(r"^Memories: +(\d+) valid, (\d+) outdated", status, re.M).groups()
        live = re.search(r"^Skills: +(\d+) live", status, re.M)[1]
        if (int(valid), int(live)) != (len(facts), len(rows)):
            raise Failed(f"`atem memory status` counts {valid} facts and {live} skills, its lists {len(facts)} and {len(rows)}")
        elsewhere = 0
        for fact in facts:
            scope, _, name = fact.pop("where").partition(":")
            on_station, why = fact["seq"].isdigit(), None
            if shared is None and on_station and (scope, name) != ("machine", me):
                elsewhere += 1
                continue
            fact["scope"] = {"machine": ["--scope", "host"], "global": ["--scope", "global"]}.get(scope) or repo_of.get(fact["id"])
            if scope == "machine" and name != me:
                why = f"a machine fact of the host {name}: export it there"
            elif scope != "machine" and not on_station:
                why = "only this host has it, Station doesn't"
            elif not fact["scope"]:
                why = f"no Git remote named for its project: {name}"
            try:
                fact["valid_at"] = calendar.timegm(time.strptime(fact["valid_at"], "%Y-%m-%d %H:%M"))
            except ValueError:
                why = why or "the date it became valid can't be read"
            if why:
                leave(f"fact {fact['id']}", why, **fact)
            else:
                out["facts"].append(fact)
        if shared is not None:
            for name, version, project in rows:
                key = next((k for k in installed if k[1:] == (name, int(version)) and k[0].split("/")[-1] == project.lower()), None)
                if key:
                    out["skills"].append(installed.pop(key))
                else:
                    why = f", or no Git remote named for its project: {project}" if project else ""
                    leave(f"skill {name} v{version}", f"no unedited copy of it is installed{why}")
            held = re.search(r"^Unreadable: .*? \((.*)\); held", status, re.M)
            for which in held[1].split(", ") if held else []:
                leave(f"skill {which}", "it doesn't open on this host")
            try:
                vaults = list_vaults(scratch)
            except Failed as why:
                vaults = []
                leave("the vaults", why)
            for i, vault in enumerate(vaults):
                try:
                    vault["entries"] = read_vault("--vault-id", vault["id"], cwd=scratch)
                except Failed as why:
                    vault["why"] = str(why)
                if sum(v["id"] == vault["id"] for v in vaults) > 1 or vault.get("why", "").startswith("vault returned 404"):
                    # Its line may be one of the summary before.
                    vaults[max(i - 1, 0)]["why"] = vault["why"] = "its summary can't be told apart"
            for vault in vaults:
                if "why" in vault:
                    leave(f"vault {vault['id']}", **vault)
                elif vault["summary"] != DIRECTORY:
                    out["vaults"].append(vault)
        save(folder / "export.json", out)
    finally:
        shutil.rmtree(scratch)
    print(f"Exported {len(out['facts'])} of {valid} valid facts, {len(out['skills'])} of {live} skills, "
          f"{len(out['vaults'])} vaults ({sum(len(vault['entries']) for vault in out['vaults'])} entries).")
    print(f"Left out: {outdated} outdated facts, and earlier versions of skills and vault entries.")
    if shared is None:
        print(f"Left to the host with --shared: {elsewhere} facts Station has, {live} skills (compare `atem skill list`), the vaults.")
    report("rows weren't placed. export.json has them, with what could be read", [f"{r['row']}: {r['why']}" for r in out["not placed"]])
    return 1 if out["not placed"] else 0


def report(what, lines):
    if lines:
        print(f"{len(lines)} {what}:", *lines, sep="\n  ")


def import_(folder):
    data = json.loads((folder / "export.json").read_text())
    host = platform.node().split(".")[0].lower()
    if data["host"].split(".")[0].lower() != host:
        raise Failed(f"{folder} was exported on {data['host']}: import it there")
    try:
        atem("vault", "list", "--all", cwd=folder)
    except Failed as why:
        raise Failed(f"this needs v0.20.0, paired and unlocked: {why}") from None
    sync(folder)
    # What is done, by row: written after each step, so a second run goes on from there.
    path = folder / "imported.json"
    done = json.loads(path.read_text()) if path.exists() else {}
    lost = []

    def mark(row, state):
        done[row] = state
        save(path, done)

    # Facts. Adding one again adds nothing, so a fact is done once Station has it.
    sent = {}
    for fact in data["facts"]:
        row, agent = f"fact {fact['id']}", "codex" if fact["source"].startswith("codex @ ") else "cli"
        if row in done:
            continue
        try:
            atem("memory", "add", *fact["scope"], "--confidence", fact["confidence"], "--agent", agent,
                 "--valid-at", str(fact["valid_at"]), "--", fact["content"], cwd=folder)
            # A list leaves out a text's last line end.
            sent.setdefault(tuple(fact["scope"]), []).append((row, fact["content"].removesuffix("\n")))
        except Failed as why:
            lost.append(f"{row}: {why}")
    if sent:
        sync(folder)
    for scope, rows in sent.items():
        here = {fact["content"]: fact for fact in list_facts(*scope, cwd=folder)}
        for row, content in rows:
            if content not in here:
                lost.append(f"{row}: Station refused it, or one that differs only in case or spaces is there")
            elif here[content]["seq"].isdigit():
                mark(row, True)
            else:
                lost.append(f"{row}: Station didn't take it. `atem memory rm {here[content]['id']}`, then run this again")

    # Skills. Adding one again makes a new version, so it is marked when added too.
    for skill in data["skills"]:
        row = f"skill {skill['name']} ({skill['scope'][1]})"
        history = ["skill", "history", skill["name"], *skill["scope"]]
        try:
            if done.get(row) is True:
                continue
            if row not in done:
                if not atem(*history, cwd=folder).startswith("No history for skill "):
                    raise Failed("there is one of this name already, left as it is")
                with tempfile.TemporaryDirectory(dir=folder) as source:
                    for name, text in skill["files"].items():
                        file = Path(source, name)
                        file.parent.mkdir(parents=True, exist_ok=True)
                        file.write_bytes(base64.b64decode(text))
                    atem("skill", "add", source, "--name", skill["name"], *skill["scope"], cwd=folder)
                mark(row, "added")
            if atem(*history, cwd=folder).startswith("No history for skill "):
                raise Failed("Station didn't take it yet (`atem sync` says more)")
            mark(row, True)
        except Failed as why:
            lost.append(f"{row}: {why}")

    # Vaults. The new vault's id is marked once it is made; what it holds says where to go on.
    for vault in data["vaults"]:
        row, entries, at = f"vault {vault['id']}", vault["entries"], ""
        if row in done:
            continue
        try:
            if f"{row} is" not in done:
                made = atem("vault", "new", "--scope", "global", f"--summary={vault['summary']}", cwd=folder)
                mark(f"{row} is", re.match(r"Created vault (\S+)", made)[1])
            new = done[f"{row} is"]
            for number in range(len(read_vault(new, cwd=folder)) + 1, len(entries) + 1):
                at = f" from entry {number} of {len(entries)}"
                try:
                    atem("vault", "write", new, f"--text={entries[number - 1]}", cwd=folder)
                except NoArgument as why:
                    mark(f"{row} entry {number}", str(why))
                    atem("vault", "write", new, f"--text={STAND_IN}", cwd=folder)
            at, held = "", read_vault(new, cwd=folder)
            put_off = [n for n in range(len(entries)) if f"{row} entry {n + 1}" in done]
            for n in put_off:
                entries[n] = held[n]  # the owner's own by now, or still the stand-in
            if held != entries:
                raise Failed(f"the new vault {new} doesn't hold the same")
            waits = [f"entry {n + 1} ({done[f'{row} entry {n + 1}']})" for n in put_off if held[n] == STAND_IN]
            if waits:
                raise Failed(f"all is there but {', '.join(waits)}. Write your own there: `atem vault write {new} --entry-id N --text=...`")
            mark(row, True)
        except Failed as why:
            lost.append(f"{row}{at}: {why}")

    rows = len(data["facts"]) + len(data["skills"]) + len(data["vaults"])
    whole = sum(state is True for state in done.values())
    print(f"{whole} of {rows} rows are in v0.20.0.")
    if data["vaults"]:
        print(f"Vaults have new ids: {path} has each (\"vault <old id> is\").")
    if data["not placed"]:
        print(f"{len(data['not placed'])} more rows weren't placed by the export: \"not placed\" in export.json.")
    report("couldn't be added", lost)
    return 1 if whole < rows else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("export", "import"))
    parser.add_argument("dir", type=Path)
    parser.add_argument("--shared", nargs="+", metavar="WHERE", help="export: the shared rows too")
    args = parser.parse_args()
    try:
        return export(args.dir.absolute(), args.shared) if args.command == "export" else import_(args.dir.absolute())
    except Failed as why:
        print(f"Stopped: {why}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
