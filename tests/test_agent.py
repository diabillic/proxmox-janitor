import importlib.machinery
import importlib.util
import json
import pathlib
import re
import subprocess
from datetime import datetime

import pytest

from proxmox_janitor.config import Config
from proxmox_janitor.findings import Finding
from proxmox_janitor.monitor import GIB, MIB, Monitor, grow_gb, resize_to
from proxmox_janitor.notify import CPU, DISK, MEM, PENDING, RESTART, Notifier, is_health
from proxmox_janitor.pve import Cluster, Remote, RemoteError
from proxmox_janitor.state import State

ROOT = pathlib.Path(__file__).resolve().parent.parent

UPD = [{"pkg": "libc6", "from": "2.41-12", "to": "2.41-12+deb13u1", "security": True},
       {"pkg": "curl", "from": "8.14.1-1", "to": "8.14.1-2", "security": False}]

GUESTS = [
    {"vmid": 101, "name": "web", "node": "pve2", "type": "lxc", "status": "running", "tags": "low-priority;web"},
    {"vmid": 102, "name": "dns", "node": "pve1", "type": "lxc", "status": "running", "tags": "high-priority"},
    {"vmid": 200, "name": "docker1", "node": "pve1", "type": "qemu", "status": "running", "tags": "high-priority"},
    {"vmid": 103, "name": "off", "node": "pve2", "type": "lxc", "status": "stopped", "tags": ""},
    {"vmid": 900, "name": "tmpl", "node": "pve1", "type": "lxc", "status": "stopped", "template": 1},
]


class Killed(BaseException):  # process death must get through the window's per-step catch-all
    """Stands in for the janitor's process dying when it restarts its own guest or node."""


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeCluster:
    """Stands in for Cluster: canned answers per request, a call log, and simple reboot physics."""

    def __init__(self, guests, clock, checks=None, fail=None, need_restart=(), node_reboot=()):
        self.guests = [dict(g) for g in guests]
        self.clock, self.checks, self.fail = clock, checks or {}, fail or {}
        self.need_restart, self.node_reboot = set(need_restart), set(node_reboot)
        self.calls, self.patched, self.rebooted_at = [], set(), {}
        self.disks: dict[str, dict] = {}

    def nodes(self):
        out = []
        for n in ("pve1", "pve2"):
            up = self.clock() - self.rebooted_at[n] if n in self.rebooted_at else 10 ** 6
            out.append({"node": n, "status": "online", "cpu": 0.1, "maxcpu": 8, "mem": 1, "maxmem": 4, "uptime": up})
        return out

    def inventory(self, prefer=()):
        return {"quorate": True, "guests": [dict(g) for g in self.guests], "nodes": self.nodes()}

    def call(self, node, request, *args, timeout=900):
        self.calls.append((node, request, *args))
        if (request, *args[:1]) in self.fail:
            raise RemoteError(f"{node}: {self.fail[(request, *args[:1])]}")
        vmid = args[0] if args else None
        if request == "node-check":
            done = node in self.patched
            return {"updates": [] if done else list(UPD), "restart_needed": done and node in self.node_reboot,
                    "reasons": ["running kernel a, newest installed b"] if done and node in self.node_reboot else []}
        if request == "node-patch":
            self.patched.add(node)
            return {"ok": True, "rc": 0, "log": "done",
                    "reasons": ["running kernel a, newest installed b"] if node in self.node_reboot else []}
        if request == "node-reboot":
            self.rebooted_at[node] = self.clock() + 20
            for g in self.guests:  # everything starts on boot except 102
                if g["node"] == node and g["vmid"] == 102:
                    g["status"] = "stopped"
            return {"rebooting": True}
        if request == "guest-check":
            facts = dict(self.checks.get(vmid, {"updates": list(UPD), "restart_needed": False, "reasons": []}))
            if vmid in self.patched:
                facts["updates"] = []
                facts["restart_needed"] = vmid in self.need_restart
                facts["reasons"] = ["processes still use replaced libraries: nginx"] if vmid in self.need_restart else []
            return facts
        if request == "guest-snapshot":
            return {"snapshot": "prepatch-20261025-030000", "deleted": []}
        if request == "guest-patch":
            self.patched.add(vmid)
            return {"ok": True, "rc": 0, "log": "done"}
        if request in ("guest-reboot", "guest-delsnapshot"):
            return {"ok": True}
        if request == "guest-status":
            return {"running": True, "agent": True, "uptime": 5}
        if request == "guest-start":
            g = next(g for g in self.guests if str(g["vmid"]) == vmid)
            started = g["status"] != "running"
            g["status"] = "running"
            return {"started": started}
        if request == "guest-disks":
            return self.disks.get(vmid, {"volumes": []})
        if request == "guest-grow":
            vol = self.disks[vmid]["volumes"][0]
            fs = vol["filesystems"][0]
            fs["total"] += int(args[2]) * GIB
            return {"volumes": [vol]}
        if request == "guest-resize":
            g = next(g for g in self.guests if str(g["vmid"]) == vmid)
            return {"to": int(args[2]), "live": g["type"] == "lxc"}  # a VM takes it at its next restart
        return {"ok": True}

    def requests(self, vmid):
        return [c[1] for c in self.calls if len(c) > 2 and c[2] == vmid]


class FakeDocker:
    def __init__(self, clock, agents=("sonarr-agent",)):
        self.clock, self.agents, self.calls, self.started = clock, list(agents), [], None

    def call(self, host, request, timeout=60):
        self.calls.append((host, request))
        if request == "redeploy-start":
            self.started = self.clock()
            return {"started": True}
        return {"started": self.started, "finished": self.started + 30,
                "results": {a: {"ok": True, "log": ""} for a in self.agents}}


class FakeNotifier:
    def __init__(self):
        self.sent, self.reports = [], []

    def send(self, findings, complete=True, in_scope=None, owns=None, waiting=frozenset()):
        self.sent.append((findings, complete))

    def report(self, title, lines):
        self.reports.append((title, lines))
        return True


def cfg(tmp_path, **kw):
    c = Config(nodes={"pve1": "192.0.2.11", "pve2": "192.0.2.12"}, docker_hosts={"docker1": "192.0.2.21"},
               state_path=str(tmp_path / "s.json"))
    for k, v in kw.items():
        setattr(c, k, v)
    return c


# --- checks ---

def test_bus_offers_no_patching(tmp_path):
    from proxmox_janitor.__main__ import bus_tools
    from proxmox_janitor.bus import Runtime
    c = cfg(tmp_path)
    m = Monitor(FakeCluster(GUESTS, Clock()), c, FakeNotifier(), State(str(tmp_path / "s.json")))
    m.state["offline_nodes"]["pve2"] = 12345.0
    tools = {t.name: t for t in bus_tools(m, c, Runtime("janitor"))}
    assert tools["health"].read_only
    assert tools["health"].fn()["offline_nodes"] == {"pve2": 12345.0}
    assert not {"patch_guests", "patch_node", "redeploy_containers", "janitor_status"} & set(tools)


# --- health ---

def test_cpu_and_memory_alert_only_when_sustained(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    m = Monitor(c, cfg(tmp_path, resize=False), FakeNotifier(), State(str(tmp_path / "s.json")), clock=clock)
    inv = c.inventory()
    inv["guests"][0].update(cpu=0.95, mem=1, maxmem=10)
    inv["guests"][1].update(cpu=0.1, mem=9, maxmem=10)
    assert m.sample(inv) == []  # just started
    clock.sleep(14 * 60)
    assert m.sample(inv) == []
    clock.sleep(60)
    fs = {f.key: f for f in m.sample(inv)}
    assert set(fs) == {"cpu:guest:101", "mem:guest:102"} and fs["cpu:guest:101"].section == CPU
    assert "CPU at 95% for 15 min (alert above 75%)" in fs["cpu:guest:101"].summary
    inv["guests"][0]["cpu"] = 0.2  # back to normal: the timer resets
    assert set(f.key for f in m.sample(inv)) == {"mem:guest:102"} and "cpu:guest:101" not in m.state["over"]


def test_hosts_are_watched_too(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    m = Monitor(c, cfg(tmp_path), FakeNotifier(), State(str(tmp_path / "s.json")), clock=clock)
    inv = c.inventory()
    inv["nodes"][0].update(cpu=0.9)
    m.sample(inv)
    clock.sleep(15 * 60)
    assert [f.key for f in m.sample(inv)] == ["cpu:node:pve1"]


def test_resize_amount():
    assert resize_to("cpu", 2, 1.6, 60, 8) == 3  # 1.6 cores busy / 0.6 -> 3
    assert resize_to("cpu", 1, 1.0, 60, 8) == 2
    assert resize_to("cpu", 4, 4.0, 60, 8) == 7  # 4 / 0.6 = 6.7
    assert resize_to("cpu", 2, 2.0, 60, 3) == 3  # RESIZE_MAX_CORES
    assert resize_to("mem", 8192, 7 * GIB, 60, 32768) == 12288  # 7 GB / 0.6 = 11.7 -> next 512 MiB
    assert resize_to("mem", 1024, 1000 * MIB, 60, 32768) == 2048  # 1000/0.6 = 1667 -> next 512 MiB
    assert resize_to("mem", 1024, 800 * MIB, 60, 32768) == 1536  # at least one 512 MiB step


def test_busy_container_gets_more_cores_live(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    n = FakeNotifier()
    m = Monitor(c, cfg(tmp_path), n, State(str(tmp_path / "s.json")), clock=clock)
    inv = c.inventory()
    inv["guests"][0].update(cpu=0.9, maxcpu=2, mem=1, maxmem=10)  # container 101 on pve2
    m.sample(inv)
    clock.sleep(15 * 60)
    assert m.sample(inv) == []  # raised, not alerted
    assert ("pve2", "guest-resize", "101", "cores", "3", "90") in c.calls
    assert n.reports[-1][0] == "CPU raised" and "raised from 2 cores to 3 cores. It took effect right away." in \
        n.reports[-1][1][0]
    assert "cpu:guest:101" not in m.state["over"]  # measured again from the new size
    clock.sleep(15 * 60)  # still busy within the hour: reported, not raised again
    m.sample(inv)
    clock.sleep(15 * 60)
    fs = {f.key: f for f in m.sample(inv)}
    assert "less than an hour ago" in fs["cpu:guest:101"].summary
    assert sum(1 for x in c.calls if x[1] == "guest-resize") == 1


def test_vm_memory_comes_from_its_guest_agent_and_waits_for_a_restart(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    n = FakeNotifier()
    m = Monitor(c, cfg(tmp_path), n, State(str(tmp_path / "s.json")), clock=clock)
    inv = c.inventory()
    vm = inv["guests"][2]  # the VM on pve1
    vm.update(cpu=0.1, maxcpu=4, mem=int(7.9 * GIB), maxmem=8 * GIB, mem_source="host")  # mostly page cache
    m.sample(inv)
    clock.sleep(30 * 60)
    assert m.sample(inv) == [] and not any(x[1] == "guest-resize" for x in c.calls)
    assert m.latest["guest:200"]["mem"] is None
    vm.update(mem=7 * GIB, memtotal=int(7.7 * GIB), mem_source="agent")  # 91% as the guest sees it
    m.sample(inv)
    clock.sleep(15 * 60)
    assert m.sample(inv) == []
    assert ("pve1", "guest-resize", "200", "memory", "12288", "90") in c.calls
    assert "raised from 8 GB to 12 GB. A VM takes it at its next restart" in n.reports[-1][1][0]
    clock.sleep(2 * 3600)  # past the cooldown, still not restarted: waits instead of raising again
    m.sample(inv)
    clock.sleep(15 * 60)
    fs = {f.key: f for f in m.sample(inv)}
    assert fs["mem:guest:200"].section == MEM and "already raised to 12 GB" in fs["mem:guest:200"].summary
    assert sum(1 for x in c.calls if x[1] == "guest-resize") == 1


def test_resize_refused_by_the_node_is_reported_and_not_retried_for_an_hour(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock, fail={("guest-resize", "102"): "running guests would have over 90% of node pve1's RAM"})
    m = Monitor(c, cfg(tmp_path), FakeNotifier(), State(str(tmp_path / "s.json")), clock=clock)
    inv = c.inventory()
    inv["guests"][1].update(cpu=0.1, maxcpu=2, mem=900 * MIB, maxmem=1024 * MIB)
    m.sample(inv)
    clock.sleep(15 * 60)
    fs = {f.key: f for f in m.sample(inv)}
    assert "wasn't raised: pve1: running guests would have over 90%" in fs["mem:guest:102"].summary
    clock.sleep(60)
    assert "mem:guest:102" in {f.key for f in m.sample(inv)}
    assert sum(1 for x in c.calls if x[1] == "guest-resize") == 1


def test_resize_waits_for_a_busy_window(tmp_path):
    import threading
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    ops = threading.Lock()
    m = Monitor(c, cfg(tmp_path), FakeNotifier(), State(str(tmp_path / "s.json")), ops=ops, clock=clock)
    inv = c.inventory()
    inv["guests"][0].update(cpu=0.9, maxcpu=2, mem=1, maxmem=10)
    m.sample(inv)
    clock.sleep(15 * 60)
    with ops:
        assert m.sample(inv) == []
    assert not any(x[1] == "guest-resize" for x in c.calls)
    m.sample(inv)
    assert any(x[1] == "guest-resize" for x in c.calls)


def disks(used_gb, total_gb, growable=True, storage_used=100, storage_total=1000):
    return {"volumes": [{"disk": "scsi0", "storage": "local-lvm", "storage_used": storage_used * GIB,
                         "storage_total": storage_total * GIB,
                         "filesystems": [{"mount": "/", "type": "ext4", "used": used_gb * GIB, "total": total_gb * GIB,
                                          "growable": growable}]}]}


def test_grow_amount():
    assert grow_gb(int(36 * GIB), int(40 * GIB), 70, 5, 50) == 12  # 36/0.7 = 51.4 -> +12
    assert grow_gb(int(9 * GIB), int(10 * GIB), 70, 5, 50) == 5  # at least GROW_MIN_GB
    assert grow_gb(int(900 * GIB), int(1000 * GIB), 70, 5, 50) == 50  # at most GROW_MAX_GB


def test_full_disk_is_grown_and_reported(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    c.disks["200"] = disks(36, 40)
    n = FakeNotifier()
    m = Monitor(c, cfg(tmp_path), n, State(str(tmp_path / "s.json")), clock=clock)
    assert m.check_disks(c.inventory()) == []
    assert ("pve1", "guest-grow", "200", "scsi0", "12", "90") in c.calls
    assert n.reports[-1][0] == "Disk grown" and "was 90% full; added 12 GB" in n.reports[-1][1][0]
    assert "Now 69% used" in n.reports[-1][1][0]


def test_disks_that_cant_grow_are_reported_not_grown(tmp_path):
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    c.disks["200"] = disks(36, 40, storage_used=890)  # +12 GB would pass the storage's 90%
    c.disks["102"] = disks(9, 10, growable=False)
    c.disks["101"] = disks(5, 10)  # 50%: fine
    m = Monitor(c, cfg(tmp_path), FakeNotifier(), State(str(tmp_path / "s.json")), clock=clock)
    fs = {f.key: f for f in m.check_disks(c.inventory())}
    assert set(fs) == {"disk:guest:200:scsi0:/", "disk:guest:102:scsi0:/"} and all(f.section == DISK for f in fs.values())
    assert "would be over 90% used" in fs["disk:guest:200:scsi0:/"].summary
    assert "can't be grown automatically" in fs["disk:guest:102:scsi0:/"].summary
    assert not any(x[1] == "guest-grow" for x in c.calls)


def test_disk_grow_waits_for_a_busy_window(tmp_path):
    import threading
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    c.disks["200"] = disks(36, 40)
    ops = threading.Lock()
    m = Monitor(c, cfg(tmp_path), FakeNotifier(), State(str(tmp_path / "s.json")), ops=ops, clock=clock)
    with ops:
        assert m.check_disks(c.inventory()) == []
    assert not any(x[1] == "guest-grow" for x in c.calls)


def test_waiting_for_a_busy_window_doesnt_clear_an_alert(tmp_path):
    import threading
    clock = Clock()
    c = FakeCluster(GUESTS, clock, fail={("guest-resize", "101"): "node is full", ("guest-grow", "101"): "no space"})
    c.guests[0].update(cpu=0.9, maxcpu=2, mem=1, maxmem=10)
    c.disks["101"] = disks(36, 40)
    n = Notifier([], 24, State(str(tmp_path / "s.json")))
    sent = []
    n._deliver = lambda msg, due: sent.append(msg) or True
    ops = threading.Lock()
    m = Monitor(c, cfg(tmp_path), n, n.state, ops=ops, clock=clock)
    m.run_once()  # disk grow fails: alerted
    clock.sleep(15 * 60)
    m.run_once()  # CPU sustained, resize fails: alerted
    assert len(sent) == 2
    c.fail.clear()
    clock.sleep(61 * 60)  # both may be retried now, but the window holds the lock
    with ops:
        m.run_once()
    assert len(sent) == 2  # still a problem, so nothing is "cleared"
    m.run_once()  # window done: CPU raised, so its alert clears
    assert any(x[1] == "guest-resize" for x in c.calls[-30:])
    assert sent[-1].sections[0].heading == "✅ Cleared" and len(sent[-1].sections[0].lines) == 1
    assert "CPU at 90%" in sent[-1].sections[0].lines[0]  # the disk is still waiting for its next check


# --- notifications ---

def test_long_digests_are_paged_at_line_breaks():
    from proxmox_janitor.notice import PAGE, Message, Section
    lines = [f"**guest{i}** · CT {i} on pve1 — 44 updates (21 security)" for i in range(150)]
    msg = Message("t", "warning", [Section("⚠️ Waiting", lines), Section("ℹ️ Later", ["one", "two"])])
    pages = msg.pages()
    assert len(pages) > 1 and all(len(p) <= PAGE for p in pages)
    assert "\n".join(pages).replace("\n\n", "\n") == msg.markdown().replace("\n\n", "\n")  # nothing lost


def test_discord_gets_an_embed_and_other_urls_get_markdown(monkeypatch):
    import proxmox_janitor.notice as notice
    posted, apprised = [], []

    class Resp:
        status_code, ok, text = 200, True, ""

    monkeypatch.setattr(notice.requests, "post", lambda url, json, params, timeout: posted.append((url, json)) or Resp())
    hook = "https://discord.com/api/webhooks/" + "123/fake-TOKEN"  # split so secret scanners don't flag it
    out = notice.Outbox([hook, "ntfy://ntfy.sh/topic"])
    out.apobj.notify = lambda title, body, body_format: apprised.append((title, body)) or True
    msg = notice.Message("⚠️ 2 need attention", "warning", [notice.Section("🔥 CPU", ["**a** — 95%"])],
                         "Proxmox janitor", "footer")
    assert out.send(msg)
    embed = posted[0][1]["embeds"][0]
    assert embed["color"] == notice.COLOR["warning"] and embed["author"] == {"name": "Proxmox janitor"}
    assert apprised == [("Proxmox janitor: ⚠️ 2 need attention", embed["description"])]


def test_undelivered_digest_is_retried(tmp_path):
    n = Notifier([], 24, State(str(tmp_path / "s.json")))
    sent = []
    n._deliver = lambda msg, due: sent.append(msg) and False  # target failed
    f = [Finding("updates:node:pve1", "pve1: 3 updates")]
    n.send(f)
    n.send(f)
    assert len(sent) == 2 and n.state["notified"] == {}
    n._deliver = lambda msg, due: sent.append(msg) or True
    n.send(f)
    n.send(f)
    assert len(sent) == 3 and "updates:node:pve1" in n.state["notified"]


# --- clients and config ---

def test_remote_client_parses_and_raises():
    def runner(cmd, **kw):
        if cmd[-1] == "inventory":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"guests": []}) + "\n", "")
        return subprocess.CompletedProcess(cmd, 1, json.dumps({"error": "not quorate"}) + "\n", "")
    c = Cluster({"pve1": "192.0.2.11"}, "/k", "/kh", runner=runner)
    assert c.inventory() == {"guests": []}
    with pytest.raises(RemoteError, match="not quorate"):
        c.call("pve1", "node-patch")
    d = Remote({"docker1": "192.0.2.21"}, "/k", "/kh", user="deploy", runner=lambda cmd, **kw: (
        subprocess.CompletedProcess(cmd, 0, '{"started": true}\n', "")))
    assert d.call("docker1", "redeploy-start") == {"started": True}


def test_config(monkeypatch):
    monkeypatch.setenv("PVE_NODES", "pve1=192.0.2.11, pve2=192.0.2.12")
    monkeypatch.setenv("DOCKER_HOSTS", "docker1=192.0.2.21")
    c = Config.from_env()
    assert c.nodes == {"pve1": "192.0.2.11", "pve2": "192.0.2.12"} and c.docker_hosts == {"docker1": "192.0.2.21"}
    assert (c.cpu_percent, c.mem_percent, c.sustain_minutes, c.disk_percent, c.disk_target_percent) == (75, 75, 15, 85, 70)
    assert (c.resize, c.resize_target_percent, c.resize_max_cores, c.resize_max_mem_gb, c.node_mem_max_percent) == \
        (True, 60, 8, 32, 90)
    assert not hasattr(c, "window_day")  # patching is Patchers Anonymous's
    monkeypatch.setenv("RESIZE_TARGET_PERCENT", "75")  # must be below the thresholds
    with pytest.raises(SystemExit):
        Config.from_env()
    monkeypatch.delenv("RESIZE_TARGET_PERCENT")
    monkeypatch.setenv("DISK_TARGET_PERCENT", "90")
    with pytest.raises(SystemExit):
        Config.from_env()


# --- node/janitor-cmd (the forced command on the Proxmox nodes) ---

def node_cmd():
    path = str(ROOT / "node" / "janitor-cmd")
    loader = importlib.machinery.SourceFileLoader("janitor_cmd", path)
    spec = importlib.util.spec_from_loader("janitor_cmd", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_node_cmd_refuses_anything_unexpected():
    m = node_cmd()
    for bad in ["", "reboot", "guest-status 102; rm -rf /", "guest-status abc",
                # patching moved to Patchers Anonymous: none of it is the janitor's any more
                "node-check", "node-patch", "node-reboot", "guest-check 102", "guest-snapshot 102 2", "guest-patch 102",
                "guest-reboot 102", "guest-start 102", "guest-delsnapshot 102 prepatch-20261025-030000",
                "guest-grow 102 rootfs 0 90", "guest-grow 102 rootfs 1000 90",
                "guest-grow 102 rootfs 5 100", "guest-grow 102 rootfs 5 40", "guest-grow 102 efidisk0 5 90",
                "guest-grow 102 rootfs 5", "inventory now", "guest-resize 102 swap 1024 90",
                "guest-resize 102 cores 0 90", "guest-resize 102 memory 1024 100", "guest-resize 102 cores 4"]:
        with pytest.raises(m.Refused):
            m.dispatch(bad)
    called = []
    m.COMMANDS["guest-grow"] = (lambda *a: called.append(a) or {}, m.COMMANDS["guest-grow"][1])
    m.dispatch("guest-grow 102 mp0 12 90")
    assert called == [("102", "mp0", "12", "90")]


def node_resize_env(monkeypatch, m, config, guests, pend=None):
    ran = []
    monkeypatch.setattr(m, "guest_type", lambda vmid: "qemu")
    monkeypatch.setattr(m, "guest_config", lambda vmid, kind: dict(config))
    monkeypatch.setattr(m.socket, "gethostname", lambda: "pve1")
    monkeypatch.setattr(m, "pvesh", lambda path, timeout=60: {"cpuinfo": {"cpus": 8}, "memory": {"total": 16 * GIB}})
    monkeypatch.setattr(m, "_resources", lambda kind: guests)
    monkeypatch.setattr(m, "pending", lambda vmid, kind: pend or {})
    monkeypatch.setattr(m, "run", lambda cmd, timeout=600: ran.append(cmd) or (0, ""))
    return ran


def test_node_cmd_resize_checks_the_node_first(monkeypatch):
    m = node_cmd()
    others = [{"id": "lxc/101", "node": "pve1", "status": "running", "maxmem": 10 * GIB},
              {"id": "qemu/200", "node": "pve1", "status": "running", "maxmem": 4 * GIB},
              {"id": "lxc/300", "node": "pve2", "status": "running", "maxmem": 64 * GIB}]
    ran = node_resize_env(monkeypatch, m, {"cores": "2", "memory": "current=4096"}, others,
                          pend={"memory": ("4096", "4608")})
    with pytest.raises(m.Refused, match="over 90% of node pve1's RAM"):
        m.guest_resize("200", "memory", "4608", "90")  # 10 + 4.5 of 16 GB = 91% (pve2's guests don't count)
    with pytest.raises(m.Refused, match="over 90%"):
        m.guest_resize("200", "memory", "4608", "95")  # the caller's 95 is clamped to 90
    assert m.guest_resize("200", "memory", "4352", "95") == {"vmid": "200", "type": "qemu", "what": "memory",
                                                          "from": 4096, "to": 4352, "live": False}
    assert ran[-1] == ["qm", "set", "200", "--memory", "4352"]
    with pytest.raises(m.Refused, match="already has 4096 MiB"):
        m.guest_resize("200", "memory", "4096", "95")
    monkeypatch.setattr(m, "pvesh", lambda path, timeout=60: {"cpuinfo": {"cpus": 4}, "memory": {"total": 16 * GIB}})
    with pytest.raises(m.Refused, match="more than node pve1 has"):
        m.guest_resize("200", "cores", "6", "90")
    monkeypatch.setattr(m, "pvesh", lambda path, timeout=60: {"cpuinfo": {"cpus": 8}, "memory": {"total": 16 * GIB}})
    m.guest_resize("200", "cores", "4", "90")
    assert ran[-1] == ["qm", "set", "200", "--cores", "4"] and len(ran) == 2
    node_resize_env(monkeypatch, m, {"cores": "2", "cpulimit": "1.5"}, others)
    with pytest.raises(m.Refused, match="cpulimit"):
        m.guest_resize("200", "cores", "4", "90")


def test_node_cmd_clamps_caller_limits(monkeypatch):
    m = node_cmd()
    ran = node_resize_env(monkeypatch, m, {"cores": "2", "memory": "4096"}, [])
    monkeypatch.setattr(m, "pvesh", lambda path, timeout=60: {"cpuinfo": {"cpus": 64}, "memory": {"total": 512 * GIB}})
    assert m.guest_resize("200", "memory", "99999", "99")["to"] == 32768
    assert ran[-1] == ["qm", "set", "200", "--memory", "32768"]
    assert m.guest_resize("200", "cores", "32", "99")["to"] == 8
    monkeypatch.setattr(m, "_volumes", lambda vmid, kind: {"rootfs": {"storage": "s", "size": 0}})
    monkeypatch.setattr(m, "_storage", lambda st: {"used": 88 * GIB, "total": 100 * GIB})
    with pytest.raises(m.Refused, match="over 90% used after adding 50 GB"):
        m.guest_grow("102", "rootfs", "999", "99")  # 50 GB, 90 % at most: 138 %


def test_node_cmd_arguments_are_ascii_only():
    m = node_cmd()
    with pytest.raises(m.Refused):
        m.dispatch("guest-check 1\u0660\u0660")  # Arabic-Indic digits


def test_node_cmd_main_returns_json_on_unexpected_errors(monkeypatch, capsys):
    m = node_cmd()
    monkeypatch.setitem(m.COMMANDS, "inventory", (lambda: {}["x"], []))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "inventory")
    assert m.main() == 1
    assert "unexpected KeyError" in json.loads(capsys.readouterr().out)["error"]


DEPLOY_WORKFLOWS = sorted(p for p in ROOT.rglob("deploy.yml")
                 if p.parent.name == "workflows" and not {".venv", ".git"} & set(p.parts))


@pytest.mark.parametrize("path", DEPLOY_WORKFLOWS, ids=lambda p: p.as_posix())
def test_deploy_renders_every_setting_it_is_given(path):
    wf = path.read_text(encoding="utf-8")
    step = wf.split("- name: Render agent.env", 1)[1].split("- name:", 1)[0]
    env_block, run_block = step.split("run: |", 1)
    given = set(re.findall(r"^\s+([A-Z_]+): \$\{\{ (?:vars|secrets)\.", env_block, re.M))
    written = set(re.findall(r"[A-Z_]+", re.search(r"for v in (.*?); do", run_block, re.S).group(1)))
    assert given - written == set(), f"passed to the step but never written to agent.env: {sorted(given - written)}"


# --- Uptime Kuma ---

class FakeKuma:
    def __init__(self, monitors=None, notifications=None, docker_hosts=None):
        self.monitors = monitors or {}
        self.notifications = notifications if notifications is not None else [{"id": 3, "name": "Discord"}]
        self.docker_hosts = docker_hosts if docker_hosts is not None else [{"id": 1, "name": "docker1"},
                                                                           {"id": 2, "name": "docker2"}]
        self.added = []

    def __call__(self, url, username, password):  # stands in for the KumaClient class
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def add_monitor(self, m):
        self.added.append(m)
        return len(self.added)


class FakeDockerHosts:
    def __init__(self, containers):
        self.containers = containers

    def call(self, host, request, timeout=60):
        assert request == "containers"
        return {"containers": self.containers.get(host, [])}


def kuma_sync(tmp_path, kuma, containers):
    from proxmox_janitor.kuma import KumaSync
    c = cfg(tmp_path, docker_hosts={"docker1": "a", "docker2": "b"}, kuma_url="http://kuma:3001")
    n = FakeNotifier()
    return KumaSync(FakeDockerHosts(containers), c, n, State(str(tmp_path / "s.json")), client=kuma), n


def test_kuma_adds_a_container_monitor_for_every_agent_once(tmp_path):
    kuma = FakeKuma(monitors={"7": {"type": "docker", "docker_host": 1, "docker_container": "sonarr-agent",
                                    "name": "sonarr-agent"}})
    sync, n = kuma_sync(tmp_path, kuma, {
        "docker1": [{"name": "sonarr-agent", "kind": "agent"}, {"name": "unraid-agent", "kind": "agent"},
                    {"name": "uptime-kuma", "kind": "app"}],
        "docker2": [{"name": "new-agent", "kind": "agent"}]})
    lines = sync.run_once()
    assert [(m["docker_container"], m["docker_host"]) for m in kuma.added] == [("unraid-agent", 1), ("new-agent", 2)]
    m = kuma.added[0]
    assert m["type"] == "docker" and m["interval"] == 60 and m["maxretries"] == 1
    assert m["notificationIDList"] == {"3": True} and m["accepted_statuscodes"] == ["200-299"]
    assert len(lines) == 2 and n.reports[-1][0] == "Uptime Kuma monitors"


def test_kuma_reports_missing_setup_once(tmp_path):
    kuma = FakeKuma(notifications=[], docker_hosts=[{"id": 1, "name": "docker1"}])
    sync, n = kuma_sync(tmp_path, kuma, {"docker1": [], "docker2": [{"name": "x", "kind": "agent"}]})
    lines = sync.run_once()
    assert any("no notification called 'Discord'" in l for l in lines)
    assert any("no Docker host called 'docker2'" in l for l in lines)
    sync.run_once()
    assert [r[0] for r in n.reports] == ["Uptime Kuma sync"]  # reported once, not every sync
    assert kuma.added == []


def test_health_fails_when_a_loop_is_overdue_or_an_endpoint_is_down(tmp_path, monkeypatch):
    from proxmox_janitor import health

    monkeypatch.setenv("HEALTH_DIR", str(tmp_path / "health"))
    assert health.check()[0] == ["nothing has checked in yet"]
    health.beat("main", 60)
    problems, fine = health.check()
    assert not problems and fine[0].startswith("main ran")
    health.beat("slow", -5)
    assert health.check()[0][0].startswith("slow: overdue by 5s")
    health.reset()
    health.beat("main", 60)
    health.endpoint("bus", "http://127.0.0.1:9/health")  # nothing listens on the discard port
    problems, _ = health.check(timeout=2)
    assert len(problems) == 1 and problems[0].startswith("bus: ")


def test_discord_posts_are_sent_under_the_agents_own_name(monkeypatch):
    from proxmox_janitor import notice

    posted = []
    monkeypatch.setattr(notice, "_post_webhook", lambda url, payload: posted.append(payload) or True)
    url = "https://discord.com/api/webhooks/" + "1/fake-TOKEN"  # split so secret scanners don't flag it
    assert notice.Outbox([url]).send(notice.Message("hi"))
    notice.Outbox([url], username="Someone else").send(notice.Message("hi"))
    assert [p["username"] for p in posted] == ["proxmox-janitor", "Someone else"]
    assert posted[0]["avatar_url"].endswith("/png/proxmox.png")


def test_kuma_add_leaves_out_fields_an_older_server_lacks():
    from proxmox_janitor.kuma import KumaClient

    k = KumaClient("http://kuma.invalid", "u", "p")
    sent = []
    k._call = lambda event, monitor: sent.append(monitor) or {"monitorID": 7}
    k.monitors = {"1": {"name": "x", "type": "port", "interval": 60, "notificationIDList": {}}}  # a 1.x server
    assert k.add_monitor({"name": "a", "type": "docker", "interval": 60, "conditions": [], "rabbitmqNodes": []}) == 7
    assert sent[-1] == {"name": "a", "type": "docker", "interval": 60}
    k.monitors = {}  # nothing to judge from: send everything
    k.add_monitor({"name": "b", "conditions": []})
    assert sent[-1] == {"name": "b", "conditions": []}


# --- LXC endpoints (node/janitor-cmd) ---

def test_node_cmd_lxc_endpoints_discovers_and_rewrites(monkeypatch):
    m = node_cmd()
    with pytest.raises(m.Refused):
        m.dispatch("lxc-endpoints extra")

    monkeypatch.setattr(m.socket, "gethostname", lambda: "pve1")
    monkeypatch.setattr(m, "_resources", lambda kind: [
        {"vmid": 110, "name": "unifi-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent;prod"},
        {"vmid": 111, "name": "pihole-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 112, "name": "kasa-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 113, "name": "sonarr-failover", "node": "pve1", "type": "lxc", "status": "running",
         "tags": "agent;failover"},
        {"vmid": 114, "name": "plain-lxc", "node": "pve1", "type": "lxc", "status": "running", "tags": "web"},
        {"vmid": 115, "name": "stopped-agent", "node": "pve1", "type": "lxc", "status": "stopped", "tags": "agent"},
        {"vmid": 116, "name": "other-node-agent", "node": "pve2", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 210, "name": "vm-agent", "node": "pve1", "type": "qemu", "status": "running", "tags": "agent"},
        {"vmid": 117, "name": "no-ip-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 118, "name": "bad-url-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 119, "name": "lan-redirect-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 120, "name": "ipv6-local-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
        {"vmid": 121, "name": "unmanaged-agent", "node": "pve1", "type": "lxc", "status": "running", "tags": "agent"},
    ])

    def fake_run(cmd, timeout=600, stdout_only=False):
        assert cmd[:2] == ["pct", "exec"]
        vmid = cmd[2]
        inner = cmd[4:]
        if inner == ["hostname", "-I"]:
            return {
                "110": (0, "127.0.0.1 169.254.1.5 192.0.2.10 fe80::1\n"),
                "111": (0, "192.0.2.11\n"),
                "112": (0, "192.0.2.12\n"),
                "117": (0, "127.0.0.1 169.254.10.20 ::1\n"),
                "118": (0, "192.0.2.18\n"),
                "119": (0, "192.0.2.19\n"),
                "120": (0, "192.0.2.20\n"),
                "121": (0, "192.0.2.21\n"),
            }[vmid]
        if inner[:2] == ["sh", "-c"] and len(inner) == 5:
            assert "[ ! -L" in inner[2] and "head -c 8192" in inner[2]
            cfg_path = inner[4]
            if vmid == "110":
                assert cfg_path == "/etc/agents/unifi-agent.lxc"
                return 0, '# comment\nHEALTH_URL="http://127.0.0.1:9001/healthz"\n'
            if vmid == "111":
                # File exists with no HEALTH_URL= line -> falls back to default http://<ip>:8765/health
                assert cfg_path == "/etc/agents/pihole-agent.lxc"
                return 0, "# managed agent config without explicit HEALTH_URL\nUNIT=pihole-agent\n"
            if vmid == "112":
                assert cfg_path == "/etc/agents/kasa-agent.lxc"
                return 0, "export HEALTH_URL='http://localhost:8766/health'\n"
            if vmid == "117":
                assert cfg_path == "/etc/agents/no-ip-agent.lxc"
                return 0, "HEALTH_URL=http://127.0.0.1:8765/health\n"
            if vmid == "118":
                assert cfg_path == "/etc/agents/bad-url-agent.lxc"
                return 0, "HEALTH_URL=http://127.0.0.1:notaport/health\n"
            if vmid == "119":
                assert cfg_path == "/etc/agents/lan-redirect-agent.lxc"
                return 0, "HEALTH_URL=http://192.0.2.250:8080/secret\n"
            if vmid == "120":
                assert cfg_path == "/etc/agents/ipv6-local-agent.lxc"
                return 0, "HEALTH_URL=http://[::1]:8768/health\n"
            if vmid == "121":
                # Not a managed agent LXC (missing /etc/agents/<name>.lxc) -> skipped
                assert cfg_path == "/etc/agents/unmanaged-agent.lxc"
                return 1, ""
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(m, "run", fake_run)
    res = m.dispatch("lxc-endpoints")
    assert res["node"] == "pve1"
    by_name = {e["name"]: e for e in res["endpoints"]}
    assert set(by_name) == {
        "unifi-agent", "pihole-agent", "kasa-agent", "bad-url-agent", "lan-redirect-agent", "ipv6-local-agent",
    }
    assert "unmanaged-agent" not in by_name
    assert by_name["unifi-agent"] == {
        "vmid": "110", "name": "unifi-agent", "ip": "192.0.2.10",
        "health_url": "http://192.0.2.10:9001/healthz", "tags": ["agent", "prod"],
    }
    assert by_name["pihole-agent"] == {
        "vmid": "111", "name": "pihole-agent", "ip": "192.0.2.11",
        "health_url": "http://192.0.2.11:8765/health", "tags": ["agent"],
    }
    assert by_name["kasa-agent"] == {
        "vmid": "112", "name": "kasa-agent", "ip": "192.0.2.12",
        "health_url": "http://192.0.2.12:8766/health", "tags": ["agent"],
    }
    # Malformed port and arbitrary other-host URLs fall back safely to default rewritten to the LXC's IP
    assert by_name["bad-url-agent"]["health_url"] == "http://192.0.2.18:8765/health"
    assert by_name["lan-redirect-agent"]["health_url"] == "http://192.0.2.19:8765/health"
    assert by_name["ipv6-local-agent"]["health_url"] == "http://192.0.2.20:8768/health"
    assert m._rewrite_health_url("http://0.0.0.0:8770/health", "192.0.2.20") == "http://192.0.2.20:8770/health"
    assert m._rewrite_health_url("http://[::1/broken", "192.0.2.20") == "http://192.0.2.20:8765/health"
    assert m._rewrite_health_url("file:///etc/passwd", "192.0.2.20") == "http://192.0.2.20:8765/health"
    assert m._rewrite_health_url("https://192.0.2.20:8443/health", "192.0.2.20") == "https://192.0.2.20:8443/health"


# --- LXC Uptime Kuma sync ---

def test_plan_lxc_adds_updates_managed_and_skips_manual_and_failover(tmp_path):
    from proxmox_janitor.kuma import MANAGED_LXC, plan_lxc

    kuma = FakeKuma(monitors={
        "1": {"id": 1, "type": "http", "name": "unifi-agent", "url": "http://192.0.2.10:8765/health",
              "description": MANAGED_LXC, "interval": 120, "parent": 9, "weight": 2000,
              "path": ["Agents", "unifi-agent"], "pathName": "Agents / unifi-agent",
              "childrenIDs": [], "tags": [{"id": 1}], "forceInactive": False, "maintenance": False},
        "2": {"id": 2, "type": "http", "name": "pihole-agent", "url": "http://192.0.2.11:8765/health",
              "description": "LXC agent HTTP /health monitor"},
        "3": {"id": 3, "type": "http", "name": "manual-agent", "url": "http://192.0.2.12:8765/health",
              "description": "Hand-crafted monitor"},
        "4": {"id": 4, "type": "http", "name": "other-name", "url": "http://192.0.2.14:8765/health",
              "description": "already watching this URL"},
        "5": {"id": 5, "type": "docker", "name": "kasa-agent", "docker_host": 1, "docker_container": "kasa-agent"},
    })
    endpoints = [
        {"vmid": "110", "name": "unifi-agent", "ip": "192.0.2.50", "health_url": "http://192.0.2.50:8765/health",
         "tags": ["agent"]},  # DHCP IP changed -> update
        {"vmid": "111", "name": "pihole-agent", "ip": "192.0.2.51", "health_url": "http://192.0.2.51:8765/health",
         "tags": ["agent"]},  # legacy description + DHCP IP changed -> update
        {"vmid": "112", "name": "manual-agent", "ip": "192.0.2.52", "health_url": "http://192.0.2.52:8765/health",
         "tags": ["agent"]},  # manual monitor -> never touch
        {"vmid": "113", "name": "kasa-agent", "ip": "192.0.2.53", "health_url": "http://192.0.2.53:8765/health",
         "tags": ["agent"]},  # only docker monitor exists -> add HTTP monitor
        {"vmid": "114", "name": "url-dup-agent", "ip": "192.0.2.14", "health_url": "http://192.0.2.14:8765/health",
         "tags": ["agent"]},  # URL already monitored -> skip
        {"vmid": "115", "name": "failover-agent", "ip": "192.0.2.55", "health_url": "http://192.0.2.55:8765/health",
         "tags": ["agent", "failover"]},  # failover -> skip
    ]
    c = cfg(tmp_path, docker_hosts={}, kuma_url="http://kuma:3001")
    to_add, to_update, problems = plan_lxc(endpoints, kuma, c)
    assert problems == []
    assert [m["name"] for m in to_add] == ["kasa-agent"]
    added = to_add[0]
    assert added["type"] == "http" and added["method"] == "GET" and added["url"] == "http://192.0.2.53:8765/health"
    assert added["interval"] == 60 and added["retryInterval"] == 60 and added["resendInterval"] == 0
    assert added["maxretries"] == 1 and added["active"] is True and added["upsideDown"] is False
    assert added["ignoreTls"] is False and added["maxredirects"] == 5
    assert added["accepted_statuscodes"] == ["200-299"] and added["description"] == MANAGED_LXC
    assert added["notificationIDList"] == {"3": True}

    assert [(m["id"], m["name"], m["url"]) for m in to_update] == [
        (1, "unifi-agent", "http://192.0.2.50:8765/health"),
        (2, "pihole-agent", "http://192.0.2.51:8765/health"),
    ]
    # Read-only computed monitorList fields must never be sent to editMonitor; writable fields are preserved
    upd1 = to_update[0]
    for ro in ("path", "pathName", "childrenIDs", "tags", "forceInactive", "maintenance"):
        assert ro not in upd1
    assert upd1["interval"] == 120 and upd1["parent"] == 9 and upd1["weight"] == 2000
    assert upd1["method"] == "GET" and upd1["description"] == MANAGED_LXC


def test_kuma_sync_lxc_only_when_docker_hosts_empty(tmp_path):
    from proxmox_janitor.kuma import MANAGED_LXC, KumaSync

    class FakeKumaWithEdit(FakeKuma):
        def __init__(self, **kw):
            super().__init__(**kw)
            self.edited = []

        def edit_monitor(self, m):
            self.edited.append(m)
            return m.get("id", 0)

    class FakeLxcCluster:
        def __init__(self):
            self.calls = []

        def inventory(self):
            return {"nodes": [{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "offline"}]}

        def call(self, node, request, *args, timeout=60):
            self.calls.append((node, request))
            assert node == "pve1" and request == "lxc-endpoints"
            return {"node": "pve1", "endpoints": [
                {"vmid": "110", "name": "unifi-agent", "ip": "192.0.2.10",
                 "health_url": "http://192.0.2.10:8765/health", "tags": ["agent"]},
                {"vmid": "111", "name": "pihole-agent", "ip": "192.0.2.99",
                 "health_url": "http://192.0.2.99:8765/health", "tags": ["agent"]},
                {"vmid": "112", "name": "failover-agent", "ip": "192.0.2.12",
                 "health_url": "http://192.0.2.12:8765/health", "tags": ["agent", "failover"]},
            ]}

    class ExplodingDocker:
        def call(self, *args, **kw):
            raise AssertionError("Docker should not be called when docker_hosts is empty")

    kuma = FakeKumaWithEdit(monitors={
        "10": {"id": 10, "type": "http", "name": "pihole-agent", "url": "http://192.0.2.11:8765/health",
               "description": MANAGED_LXC},
    })
    cluster = FakeLxcCluster()
    c = cfg(tmp_path, docker_hosts={}, kuma_url="http://kuma:3001")
    n = FakeNotifier()
    sync = KumaSync(ExplodingDocker(), c, n, State(str(tmp_path / "s.json")), client=kuma, cluster=cluster)
    lines = sync.run_once()
    assert cluster.calls == [("pve1", "lxc-endpoints")]
    assert [m["name"] for m in kuma.added] == ["unifi-agent"]
    assert [(m["id"], m["url"]) for m in kuma.edited] == [(10, "http://192.0.2.99:8765/health")]
    assert len(lines) == 2 and n.reports[-1][0] == "Uptime Kuma monitors"


def test_kuma_sync_deduplicates_across_nodes_and_combines_docker_and_lxc(tmp_path):
    from proxmox_janitor.kuma import KumaSync

    class MultiNodeCluster:
        def inventory(self):
            return {"nodes": [{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"}]}

        def call(self, node, request, *args, timeout=60):
            assert request == "lxc-endpoints"
            if node == "pve1":
                return {"node": "pve1", "endpoints": [
                    {"vmid": "110", "name": "dup-agent", "ip": "192.0.2.10",
                     "health_url": "http://192.0.2.10:8765/health", "tags": ["agent"]},
                ]}
            return {"node": "pve2", "endpoints": [
                {"vmid": "111", "name": "dup-agent", "ip": "192.0.2.20",
                 "health_url": "http://192.0.2.20:8765/health", "tags": ["agent"]},
                {"vmid": "112", "name": "pve2-agent", "ip": "192.0.2.21",
                 "health_url": "http://192.0.2.21:8765/health", "tags": ["agent"]},
            ]}

    kuma = FakeKuma(notifications=[])  # missing notification should only be reported once
    c = cfg(tmp_path, docker_hosts={"docker1": "a"}, kuma_url="http://kuma:3001")
    n = FakeNotifier()
    sync = KumaSync(FakeDockerHosts({"docker1": [{"name": "dock-agent", "kind": "agent"}]}), c, n,
                    State(str(tmp_path / "s.json")), client=kuma, cluster=MultiNodeCluster())
    lines = sync.run_once()
    assert [(m["type"], m["name"]) for m in kuma.added] == [
        ("docker", "dock-agent"),
        ("http", "dup-agent"),
        ("http", "pve2-agent"),
    ]
    assert sum("no notification called 'Discord'" in l for l in lines) == 1


def test_kuma_edit_monitor_calls_socket_event():
    from proxmox_janitor.kuma import KumaClient

    k = KumaClient("http://kuma.invalid", "u", "p")
    sent = []
    k._call = lambda event, monitor: sent.append((event, monitor)) or {"ok": True, "monitorID": 10}
    k.monitors = {"10": {"id": 10, "name": "a", "type": "http", "url": "http://192.0.2.1:8765/health"}}
    assert k.edit_monitor({"id": 10, "name": "a", "type": "http", "url": "http://192.0.2.2:8765/health", "extra": 1}) == 10
    assert sent == [("editMonitor", {"id": 10, "name": "a", "type": "http", "url": "http://192.0.2.2:8765/health"})]


# --- Offline Proxmox node tracking ---

def test_offline_nodes_are_tracked_and_cleared_on_recovery(tmp_path):
    from proxmox_janitor.notify import NODE_DOWN

    assert is_health("node-down:pve2")
    clock = Clock()
    c = FakeCluster(GUESTS, clock)
    state = State(str(tmp_path / "s.json"))
    n = Notifier([], 24, state)
    sent = []
    n._deliver = lambda msg, due: sent.append(msg) or True
    m = Monitor(c, cfg(tmp_path), n, state, clock=clock)

    inv = c.inventory()
    inv["nodes"][1]["status"] = "offline"
    inv["offline"] = ["pve2"]
    fs = m.sample(inv)
    assert [f.key for f in fs] == ["node-down:pve2"]
    assert fs[0].section == NODE_DOWN
    assert fs[0].summary == "Node pve2 is offline (0 min)."
    assert state["offline_nodes"] == {"pve2": clock.now}
    n.send(fs, owns=is_health)
    assert len(sent) == 1

    clock.sleep(5 * 60)
    fs2 = m.sample(inv)
    assert fs2[0].summary == "Node pve2 is offline (5 min)."

    # Node recovers
    inv["nodes"][1]["status"] = "online"
    inv["offline"] = []
    fs3 = m.sample(inv)
    assert fs3 == []
    assert state["offline_nodes"] == {}
    n.send(fs3, owns=is_health)
    assert len(sent) == 2
    assert sent[-1].sections[0].heading == "✅ Cleared"
    assert "Node pve2 is offline" in sent[-1].sections[0].lines[0]

