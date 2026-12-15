#!/usr/bin/env python3
"""Regression checks for connected Wi-Fi ("Other Networks") background scanning."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> int:
    ieee80211_c = (ROOT / "rtw80211/openbsd/net80211/ieee80211.c").read_text(errors="replace")
    bgscan_fn = ieee80211_c[
        ieee80211_c.index("ieee80211_begin_cache_bgscan") : ieee80211_c.index("ieee80211_bgscan_timeout")
    ]
    require(
        "ieee80211_free_allnodes" not in bgscan_fn,
        "ieee80211_begin_cache_bgscan must not wipe cached neighbor nodes before scanning",
    )
    require(
        "ieee80211_node_raise_inact" in bgscan_fn,
        "ieee80211_begin_cache_bgscan must age cached nodes via ni_inact instead of deleting them",
    )

    input_c = (ROOT / "rtw80211/openbsd/net80211/ieee80211_input.c").read_text(errors="replace")
    require(
        "from_cur_bss" in input_c,
        "ieee80211_inputm must not overwrite ic_bss RSSI/rxseq with foreign beacons during bgscan",
    )
    require(
        "ni->ni_inact = 0;" in input_c[input_c.index("ieee80211_recv_probe_resp") :],
        "ieee80211_recv_probe_resp must reset ni_inact when beacons/probe responses refresh a cached AP",
    )

    for rel in [
        "AirportRTW/AirportSTAIOCTL.cpp",
        "AirportRTW/AirportRTWSkywalkInterface.cpp",
        "AirportRTW/WCL/AirportRTWSkywalkInterface.cpp",
    ]:
        src = (ROOT / rel).read_text(errors="replace")
        clear_fn = src[src.index("setSCANCACHE_CLEAR") : src.index("setDEAUTH")]
        require(
            "ic->ic_state == IEEE80211_S_RUN" in clear_fn and "ieee80211_node_raise_inact" in clear_fn,
            f"{rel}: setSCANCACHE_CLEAR must preserve and age cached nodes while associated",
        )

    ioctl_cpp = (ROOT / "AirportRTW/AirportSTAIOCTL.cpp").read_text(errors="replace")
    require(
        "case IEEE80211_EVT_SCAN_DONE:" in ioctl_cpp and "controller->fScanPending" in ioctl_cpp,
        "AirportSTAIOCTL eventHandler must complete pending scan requests on IEEE80211_EVT_SCAN_DONE",
    )

    core88 = (ROOT / "rtw/hal_rtw88/RTWCore88.cpp").read_text(errors="replace")
    require(
        "ic->ic_bgscan_start = bgscanStart;" in core88,
        "RTWCore88 must wire ic_bgscan_start for connected background scanning",
    )
    require(
        "rtw88LinuxRestoreConnectedChannel" in core88 and "sendBgScanProbeReq" in core88,
        "RTWCore88 bgscan must send wildcard probes and restore connected channel/bandwidth",
    )

    ns = (ROOT / "rtw/hal_rtw88/Rtw88Namespace.h").read_text(errors="replace")
    require(
        "#define rtw88_bgscan_home_channel airportrtw88_rtw88_bgscan_home_channel" in ns,
        "rtw88_bgscan_home_channel must be namespaced for RTW88/RTW89 symbol isolation",
    )

    print("PASS: connected Wi-Fi background scan & cache preservation verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
