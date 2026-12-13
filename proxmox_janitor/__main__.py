"""Entry point: python -m proxmox_janitor [--once]."""

from __future__ import annotations

import argparse
import logging
import os
import threading

from . import health
from .bus import Approvals, BusTool, Runtime, schema, serve_mcp
from .config import Config
from .kuma import KumaSync
from .monitor import Monitor
from .notify import Notifier
from .pve import Cluster, Remote
from .state import State

log = logging.getLogger("proxmox_janitor")


def bus_tools(monitor: Monitor, cfg: Config, runtime: Runtime) -> list[BusTool]:
    """What the assistant may call: read-only. Patching moved to Patchers Anonymous."""
    return runtime.common_tools(check_is_destructive=False) + [
        BusTool("health", "Current CPU and memory use of every node and running guest (percent), and which are "
                "over their threshold and since when.", schema(),
                lambda: {"latest": monitor.latest, "over_since": dict(monitor.state["over"]),
                         "offline_nodes": dict(monitor.state["offline_nodes"]),
                         "thresholds": {"cpu": cfg.cpu_percent, "mem": cfg.mem_percent,
                                        "minutes": cfg.sustain_minutes, "disk": cfg.disk_percent}}),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Proxmox janitor")
    parser.add_argument("--once", action="store_true", help="run one health pass, then exit (no changes)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config.from_env()
    state = State(cfg.state_path)
    footer = (f"CPU/RAM {cfg.cpu_percent}%/{cfg.mem_percent}% for {cfg.sustain_minutes} min · disks {cfg.disk_percent}% · "
              "patching: Patchers Anonymous")
    notifier = Notifier(cfg.notify_urls, cfg.renotify_hours, state, cfg.bot_alert_url, cfg.bus_token, footer)
    runtime = Runtime("janitor", revision=_revision())
    cluster = Cluster(cfg.nodes, cfg.ssh_key, cfg.known_hosts)
    docker = Remote(cfg.docker_hosts, cfg.ssh_key, cfg.known_hosts, user="deploy")
    monitor = Monitor(cluster, cfg, notifier, state, threading.Lock())
    if args.once:
        monitor.grow = False  # --once changes nothing
        monitor.run_once()
        return

    approvals = Approvals("janitor", cfg.approval_urls, mode=cfg.approval_mode)
    health.reset()
    if cfg.bus_token and cfg.bus_port:
        serve_mcp("0.0.0.0", cfg.bus_port, cfg.bus_token, bus_tools(monitor, cfg, runtime), "proxmox-janitor",
                  approvals)
        health.endpoint("agent bus", f"http://127.0.0.1:{cfg.bus_port}/health")
    log.info("Starting: nodes=%s cpu/mem=%s/%s%% for %smin disk=%s%%->%s%% bus=%s",
             ",".join(cfg.nodes), cfg.cpu_percent, cfg.mem_percent, cfg.sustain_minutes, cfg.disk_percent,
             cfg.disk_target_percent, bool(cfg.bus_token))
    log.info("Uptime Kuma: %s", f"{cfg.kuma_url} every {cfg.kuma_sync_minutes} min" if cfg.kuma_url else "off")

    threading.Thread(target=monitor.loop, name="janitor-monitor", daemon=True).start()
    if cfg.kuma_url:
        threading.Thread(target=KumaSync(docker, cfg, notifier, state, cluster=cluster).loop,
                         name="janitor-kuma", daemon=True).start()
    while True:
        health.beat("scheduler", 120)
        if runtime.wake.wait(30):  # "check now": the monitor already runs every MONITOR_SECONDS
            runtime.wake.clear()


def _revision() -> str:
    try:
        with open(os.path.join(os.path.dirname(__file__), "..", "REVISION"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "dev"


if __name__ == "__main__":
    main()
