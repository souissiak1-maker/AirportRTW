#!/usr/bin/env python3
"""Regression and ASan/UBSan execution tests for boot power state and sleep/wake recovery."""

from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


def verify_static_invariants() -> None:
    for rel in ["AirportRTW/AirportRTW.cpp", "AirportRTW/AirportRTWV2.cpp"]:
        src = (ROOT / rel).read_text(errors="replace").replace("\r\n", "\n")
        init_fn = extract_between(src, "bool AirportRTW::init(", "IOService* AirportRTW::probe(" if "AirportRTW.cpp" in rel else "IOService* AirportRTW::probe(")
        require("power_state = 1;" in init_fn, f"{rel}: init() must default power_state to 1 so cold boot never leaves Wi-Fi stuck OFF")

    wcl_src = (ROOT / "AirportRTW/WCL/AirportRTWV2.cpp").read_text(errors="replace").replace("\r\n", "\n")
    wcl_init = extract_between(wcl_src, "bool AirportRTW::init(", "IOService* AirportRTW::probe(")
    require(
        "#ifdef AIRPORT_WCL\n    power_state = 0;\n#else\n    power_state = 1;\n#endif" in wcl_init,
        "WCL/AirportRTWV2.cpp: init() must preserve power_state=0 for AIRPORT_WCL MAC init while defaulting non-WCL to 1",
    )

    for rel in [
        "AirportRTW/AirportSTAIOCTL.cpp",
        "AirportRTW/AirportRTWV2.cpp",
        "AirportRTW/WCL/AirportRTWV2.cpp",
    ]:
        src = (ROOT / rel).read_text(errors="replace").replace("\r\n", "\n")
        require(
            "changePowerStateToPriv(2)" not in src and "changePowerStateToPriv(1)" not in src,
            f"{rel}: setPOWER must not pass out-of-range ordinal 2 or inverted ordinal 1 to changePowerStateToPriv",
        )
        require(
            "changePowerStateToPriv(kPowerStateOn)" in src,
            f"{rel}: setPOWER must request kPowerStateOn when enabling radio power",
        )

    for rel in [
        "AirportRTW/AirportSTAIOCTL.cpp",
        "AirportRTW/AirportRTWSkywalkInterface.cpp",
    ]:
        src = (ROOT / rel).read_text(errors="replace").replace("\r\n", "\n")
        require(
            "initialSweepActive" in src and "ic->ic_scan_count == 0" in src,
            f"{rel}: scan requests during initial/post-wake active sweep must wait for full 2.4/5 GHz completion",
        )

    core88 = (ROOT / "rtw/hal_rtw88/RTWCore88.cpp").read_text(errors="replace").replace("\r\n", "\n")
    enable_fn = extract_between(core88, "IOReturn RTWCore88::enable(", "IOReturn RTWCore88::disable(")
    disable_fn = extract_between(core88, "IOReturn RTWCore88::disable(", "void RTWCore88::free(")
    require(
        "transport->enableInterrupts();" in enable_fn and "transport->disableInterrupts();" in disable_fn,
        "RTWCore88::enable/disable must symmetrically arm and disarm PCI interrupts across sleep/wake",
    )
    require(
        "owner->scanDwellTimer->setTimeoutMS(90);" in core88,
        "RTWCore88 scan dwell must complete 37-channel sweep within CoreWLAN's 4.0s XPC timeout",
    )

    pci_c = (ROOT / "rtw/hal_rtw88/driver/pci.c").read_text(errors="replace").replace("\r\n", "\n")
    setup_fn = extract_between(pci_c, "static int rtw_pci_setup(", "static void rtw_pci_dma_release(")
    reset_fn = extract_between(pci_c, "static void rtw_pci_reset_buf_desc(", "static void rtw_pci_reset_trx_ring(")
    require(
        "rtw_pci_phy_cfg(rtwdev);" in setup_fn,
        "rtw_pci_setup must re-apply PCIe PHY / completion-timeout config after D3->D0 wake",
    )
    require(
        "rtw_pci_sync_rx_desc_device(" in reset_fn,
        "rtw_pci_reset_buf_desc must re-sync RX buffer descriptors so rx_tag starts cleanly after sleep/wake",
    )


def run_cpp_execution_harness() -> None:
    airport_cpp = (ROOT / "AirportRTW/AirportRTW.cpp").read_text(errors="replace").replace("\r\n", "\n")
    ioctl_cpp = (ROOT / "AirportRTW/AirportSTAIOCTL.cpp").read_text(errors="replace").replace("\r\n", "\n")

    pci_pm_fn = extract_between(
        airport_cpp,
        "bool AirportRTW::initPCIPowerManagment(IOPCIDevice *provider)",
        "bool AirportRTW::createWorkLoop()",
    )
    pm_block = extract_between(
        airport_cpp,
        "static IOPMPowerState powerStateArray[kPowerStateCount]",
        "int AirportRTW::\noutputRaw80211Packet",
    )
    set_power_fn = extract_between(
        ioctl_cpp,
        "IOReturn AirportRTW::\nsetPOWER(",
        "IOReturn AirportRTW::\nsetASSOCIATE(",
    )

    harness = r'''
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>

using UInt8 = uint8_t;
using UInt16 = uint16_t;
using UInt32 = uint32_t;
using IOReturn = int;
using IOOptionBits = uint32_t;
using thread_call_param_t = void *;
using thread_call_func_t = void (*)(thread_call_param_t, thread_call_param_t);

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnError = -1;
constexpr IOReturn IOPMAckImplied = 0;
constexpr UInt32 kIOPMDeviceUsable = 1;
constexpr UInt32 kIOPMPowerOn = 2;
constexpr UInt32 kIONetworkLinkValid = 1;
constexpr UInt32 kIONetworkLinkActive = 2;

constexpr int kIOPCIConfigCommand = 0x04;
constexpr int kIOPCIPowerManagementCapability = 0x01;
constexpr UInt16 kIOPCICommandIOSpace = 0x0001;
constexpr UInt16 kIOPCICommandMemorySpace = 0x0002;
constexpr UInt16 kIOPCICommandBusMaster = 0x0004;
constexpr UInt16 kIOPCICommandMemWrInvalidate = 0x0010;
constexpr UInt16 kPCIPMCPMESupportFromD3Cold = 0x8000;

constexpr int IFF_UP = 0x1;
constexpr int IFF_RUNNING = 0x40;
constexpr int IEEE80211_NWID_LEN = 32;
constexpr int IEEE80211_ADDR_LEN = 6;
constexpr int APPLE80211_MAX_RSN_IE_LEN = 257;
constexpr uint32_t IEEE80211_F_DESBSSID = 0x10;
constexpr int APPLE80211_STATUS_UNAVAILABLE = 1;
constexpr int APPLE80211_REASON_ASSOC_LEAVING = 3;
constexpr uint32_t APPLE80211_M_POWER_CHANGED = 1;

#define USE_APPLE_SUPPLICANT 1
#define XYLog(...) do {} while (0)
#define RTW_LOG(...) do {} while (0)
#define bzero(p, n) memset((p), 0, (n))

enum {
    kPowerStateOff = 0,
    kPowerStateOn,
    kPowerStateCount
};

struct IOPMPowerState {
    int version;
    UInt32 capabilityFlags, outputPowerCharacter, inputPowerRequirement;
    int a, b, c, d, e, f, g, h;
};

static void IOSleep(int) {}

struct ThreadCall {
    thread_call_func_t fn;
    thread_call_param_t param0;
    bool pending {false};
};

static ThreadCall *thread_call_allocate(thread_call_func_t fn, thread_call_param_t p0) {
    return new ThreadCall{fn, p0, false};
}
static void thread_call_free(ThreadCall *tc) { delete tc; }
static bool thread_call_enter(ThreadCall *tc) {
    bool was = tc->pending;
    tc->pending = true;
    return was;
}
static bool thread_call_cancel(ThreadCall *tc) {
    bool was = tc->pending;
    tc->pending = false;
    return was;
}
using thread_call_t = ThreadCall *;

struct IOService;
using OSObject = IOService;

struct IOCommandGate {
    using Action = IOReturn (*)(IOService *, void *, void *, void *, void *);
    IOService *owner;
    IOReturn runAction(Action action, void *arg0 = nullptr, void *arg1 = nullptr,
                       void *arg2 = nullptr, void *arg3 = nullptr) {
        return action(owner, arg0, arg1, arg2, arg3);
    }
};

struct IOService {
    int refcount {1};
    int ackCount {0};
    int registerCount {0};
    unsigned long lastPrivPowerOrdinal {999};
    void retain() { ++refcount; }
    void release() { --refcount; assert(refcount >= 0); }
    void acknowledgeSetPowerState() { ++ackCount; }
    IOReturn registerPowerDriver(IOService *, IOPMPowerState *, UInt32 count) {
        assert(count == kPowerStateCount);
        ++registerCount;
        return kIOReturnSuccess;
    }
    void changePowerStateToPriv(unsigned long ordinal) {
        assert(ordinal < kPowerStateCount);
        lastPrivPowerOrdinal = ordinal;
    }
};

struct IOPCIDevice {
    UInt16 command {kIOPCICommandIOSpace};
    UInt16 pmcsr {0x0003}; // Start in D3hot!
    UInt8 reg41 {0xff};
    bool busMasterProp {false};
    bool memEnableProp {false};

    bool findPCICapability(int cap, UInt8 *offset) {
        if (cap == kIOPCIPowerManagementCapability) {
            *offset = 0x40;
            return true;
        }
        return false;
    }
    UInt32 configRead32(int offset) {
        if (offset == 0x40)
            return static_cast<UInt32>(kPCIPMCPMESupportFromD3Cold) << 16;
        return 0;
    }
    UInt16 configRead16(int offset) {
        if (offset == kIOPCIConfigCommand) return command;
        if (offset == 0x44) return pmcsr;
        return 0;
    }
    void configWrite16(int offset, UInt16 val) {
        if (offset == 0x44) {
            // Simulate PCI PM 1.2 D3hot -> D0 internal function reset (No_Soft_Reset == 0):
            // transitioning from D3hot (3) to D0 (0) resets PCI_COMMAND and reg 0x41!
            if ((pmcsr & 0x3) == 0x3 && (val & 0x3) == 0x0) {
                command = 0;
                reg41 = 0xff;
            }
            pmcsr = val & 0x0003;
            return;
        }
        if (offset == kIOPCIConfigCommand) {
            // Writes while still in D3hot would be wiped by D3->D0 reset above.
            command = val;
        }
    }
    void configWrite8(int offset, UInt8 val) {
        if (offset == 0x41) reg41 = val;
    }
    void setBusMasterEnable(bool en) {
        busMasterProp = en;
        if (en) command |= kIOPCICommandBusMaster;
        else command &= ~kIOPCICommandBusMaster;
    }
    void setMemoryEnable(bool en) {
        memEnableProp = en;
        if (en) command |= kIOPCICommandMemorySpace;
        else command &= ~kIOPCICommandMemorySpace;
    }
};

struct IOTimerEventSource {
    int cancelCount {0};
    void cancelTimeout() { ++cancelCount; }
};

struct IONetworkInterface : IOService {
    std::vector<uint32_t> messages;
    void postMessage(uint32_t msg) { messages.push_back(msg); }
};
using AirportRTWInterface = IONetworkInterface;

struct ieee80211com {
    struct {
        struct {
            int if_flags {0};
        } ac_if;
    } ic_ac;
    uint8_t ic_des_essid[IEEE80211_NWID_LEN] {};
    int ic_des_esslen {0};
    uint8_t ic_des_bssid[IEEE80211_ADDR_LEN] {};
    uint32_t ic_flags {0};
    uint8_t ic_rsn_ie_override[APPLE80211_MAX_RSN_IE_LEN] {};
    int ic_assoc_status {0};
    int ic_deauth_reason {0};
    int ic_mgt_timer {0};
    int ic_preserve_scan_cache {0};
};

static int delEssCalls = 0, deselectEssCalls = 0, ifstatsCalls = 0;
static void ieee80211_del_ess(ieee80211com *, const char *, int, int) { ++delEssCalls; }
static void ieee80211_deselect_ess(ieee80211com *ic) {
    ++deselectEssCalls;
    memset(ic->ic_des_essid, 0, sizeof(ic->ic_des_essid));
    ic->ic_des_esslen = 0;
}
static void net80211_ifstats(ieee80211com *) { ++ifstatsCalls; }

struct ItlHalService {
    ieee80211com ic;
    int enableCalls {0};
    int disableCalls {0};
    int preserveCacheSawDuringDisable {0};
    ieee80211com *get80211Controller() { return &ic; }
};

struct apple80211_power_data {
    uint32_t version;
    uint32_t num_radios;
    uint32_t power_state[4];
};

struct AirportRTW : IOService {
    IOCommandGate gate {this};
    IOPCIDevice *pciNub {nullptr};
    ItlHalService *fHalService {nullptr};
    AirportRTWInterface *fNetIf {nullptr};
    IOTimerEventSource *scanSource {nullptr};

    thread_call_t powerOnThreadCall {nullptr};
    thread_call_t powerOffThreadCall {nullptr};
    UInt32 pmPowerState {kPowerStateOn};
    volatile UInt32 pmRequestedPowerState {kPowerStateOn};
    IOService *pmPolicyMaker {nullptr};
    UInt8 pmPCICapPtr {0};
    bool magicPacketEnabled {false};
    bool magicPacketSupported {false};

    uint8_t power_state {1};
    bool fScanPending {false};
    bool disassocIsVoluntary {false};
    UInt32 currentStatus {kIONetworkLinkValid};

    IOCommandGate *getCommandGate() { return &gate; }

    void enableAdapter(IONetworkInterface *) {
        ++fHalService->enableCalls;
        fHalService->ic.ic_ac.ac_if.if_flags |= (IFF_UP | IFF_RUNNING);
    }
    void disableAdapter(IONetworkInterface *) {
        ++fHalService->disableCalls;
        fHalService->preserveCacheSawDuringDisable = fHalService->ic.ic_preserve_scan_cache;
        fHalService->ic.ic_ac.ac_if.if_flags &= ~(IFF_UP | IFF_RUNNING);
    }
    void setLinkStatus(UInt32 status) { currentStatus = status; }

    bool initPCIPowerManagment(IOPCIDevice *provider);
    void unregistPM();
    IOReturn setPowerState(unsigned long powerStateOrdinal, IOService *policyMaker);
    IOReturn setWakeOnMagicPacket(bool active);
    IOReturn registerWithPolicyMaker(IOService *policyMaker);
    void setPowerStateOff();
    void setPowerStateOn();
    IOReturn setPOWER(OSObject *object, struct apple80211_power_data *pd);
};
''' + pci_pm_fn + "\n" + pm_block + "\n" + set_power_fn + r'''

static void drainThreadCall(thread_call_t tc) {
    if (tc && tc->pending) {
        tc->pending = false;
        tc->fn(tc->param0, nullptr);
    }
}

int main() {
    IOPCIDevice pci;
    ItlHalService hal;
    AirportRTWInterface netif;
    IOTimerEventSource timer;
    IOService policyMaker;
    AirportRTW drv;
    drv.pciNub = &pci;
    drv.fHalService = &hal;
    drv.fNetIf = &netif;
    drv.scanSource = &timer;

    // 1. Verify PCIe D3hot -> D0 transition happens BEFORE restoring PCI_COMMAND & 0x41.
    pci.pmcsr = 0x0003; // D3hot
    assert(drv.initPCIPowerManagment(&pci));
    assert(pci.pmcsr == 0x0000);
    assert((pci.command & kIOPCICommandBusMaster) != 0);
    assert((pci.command & kIOPCICommandMemorySpace) != 0);
    assert((pci.command & kIOPCICommandIOSpace) == 0);
    assert(pci.reg41 == 0);
    assert(drv.magicPacketSupported);

    // 2. Register PM and simulate active Wi-Fi connection before sleep.
    assert(drv.registerWithPolicyMaker(&policyMaker) == kIOReturnSuccess);
    drv.enableAdapter(&netif);
    drv.currentStatus = kIONetworkLinkValid | kIONetworkLinkActive;
    strcpy(reinterpret_cast<char *>(hal.ic.ic_des_essid), "Van Quy 5G");
    hal.ic.ic_des_esslen = 10;
    hal.ic.ic_flags = IEEE80211_F_DESBSSID;
    hal.ic.ic_rsn_ie_override[1] = 20;

    // 3. Rapid Sleep -> Wake BEFORE powerOffThreadCall runs: must cancel off-call & keep Wi-Fi running!
    int enablesBefore = hal.enableCalls;
    int disablesBefore = hal.disableCalls;
    assert(drv.setPowerState(kPowerStateOff, &policyMaker) == 10000000);
    assert(drv.powerOffThreadCall->pending);
    assert(drv.setPowerState(kPowerStateOn, &policyMaker) == 10000000);
    assert(!drv.powerOffThreadCall->pending);
    drainThreadCall(drv.powerOnThreadCall);
    assert(hal.disableCalls == disablesBefore);
    assert(hal.enableCalls == enablesBefore);
    assert(drv.power_state == 1);
    assert(drv.pmPowerState == kPowerStateOn);
    assert(drv.refcount == 1);

    // 4. Rapid Sleep -> Wake AFTER powerOffThreadCall was already dequeued by worker thread:
    //    stale off-worker must NOT turn adapter off after wake was requested!
    assert(drv.setPowerState(kPowerStateOff, &policyMaker) == 10000000);
    drv.powerOffThreadCall->pending = false; // Simulate worker dequeued before cancel
    assert(drv.setPowerState(kPowerStateOn, &policyMaker) == 10000000);
    // Worker A runs now:
    drv.powerOffThreadCall->fn(drv.powerOffThreadCall->param0, nullptr);
    assert(hal.disableCalls == disablesBefore); // Must be skipped!
    // Worker B runs now:
    drainThreadCall(drv.powerOnThreadCall);
    assert(drv.pmPowerState == kPowerStateOn);
    assert((hal.ic.ic_ac.ac_if.if_flags & IFF_RUNNING) != 0);
    assert(drv.refcount == 1);

    // 5. Full Sleep -> Wake cycle (e.g. 7s sleep or multi-hour deep sleep):
    pci.pmcsr = 0x0003; // Chip drops to D3 during sleep
    assert(drv.setPowerState(kPowerStateOff, &policyMaker) == 10000000);
    drainThreadCall(drv.powerOffThreadCall);
    assert(drv.pmPowerState == kPowerStateOff);
    assert(drv.power_state == 1); // Radio preference stays ON!
    assert(!drv.disassocIsVoluntary); // Sleep disconnect is involuntary so airportd auto-joins!
    assert(hal.ic.ic_des_esslen == 0); // Cleared so net80211 does not hijack WPA2 join without supplicant!
    assert((hal.ic.ic_flags & IEEE80211_F_DESBSSID) == 0);
    assert(hal.ic.ic_rsn_ie_override[1] == 0);
    assert(hal.preserveCacheSawDuringDisable == 1); // Scan cache preserved across sleep!
    assert(drv.currentStatus == kIONetworkLinkValid);

    netif.messages.clear();
    assert(drv.setPowerState(kPowerStateOn, &policyMaker) == 10000000);
    drainThreadCall(drv.powerOnThreadCall);
    assert(drv.pmPowerState == kPowerStateOn);
    assert(drv.power_state == 1);
    assert(pci.pmcsr == 0x0000);
    assert((pci.command & (kIOPCICommandBusMaster | kIOPCICommandMemorySpace)) ==
           (kIOPCICommandBusMaster | kIOPCICommandMemorySpace));
    assert((hal.ic.ic_ac.ac_if.if_flags & IFF_RUNNING) != 0);
    assert(!netif.messages.empty() && netif.messages.back() == APPLE80211_M_POWER_CHANGED);
    assert(drv.refcount == 1);

    // 6. Verify setPOWER(0) and setPOWER(1) even when IFF_UP is pre-set without IFF_RUNNING:
    apple80211_power_data pd = {1, 4, {0, 0, 0, 0}};
    assert(drv.setPOWER(&netif, &pd) == kIOReturnSuccess);
    assert(drv.power_state == 0);
    assert(drv.disassocIsVoluntary);
    assert((hal.ic.ic_ac.ac_if.if_flags & IFF_RUNNING) == 0);

    // Simulate BSD leaving IFF_UP set while adapter is not IFF_RUNNING:
    hal.ic.ic_ac.ac_if.if_flags = IFF_UP;
    pd.power_state[0] = 1;
    assert(drv.setPOWER(&netif, &pd) == kIOReturnSuccess);
    assert(drv.power_state == 1);
    assert(drv.lastPrivPowerOrdinal == kPowerStateOn);
    assert((hal.ic.ic_ac.ac_if.if_flags & IFF_RUNNING) != 0);

    drv.unregistPM();
    assert(drv.refcount == 1);
    return 0;
}
'''

    with tempfile.TemporaryDirectory(prefix="rtw88-sleep-wake-") as tmp:
        cpp_path = Path(tmp) / "sleep_wake_test.cpp"
        bin_path = Path(tmp) / "sleep_wake_test"
        cpp_path.write_text(harness)
        subprocess.run(
            [
                "xcrun",
                "clang++",
                "-std=c++14",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-parameter",
                "-Wno-unused-variable",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                str(cpp_path),
                "-o",
                str(bin_path),
            ],
            check=True,
        )
        subprocess.run([str(bin_path)], check=True, timeout=15)


def main() -> int:
    verify_static_invariants()
    run_cpp_execution_harness()
    print("PASS: boot power_state, PCIe D3->D0 recovery, setPOWER ordinals, and rapid sleep/wake races verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
