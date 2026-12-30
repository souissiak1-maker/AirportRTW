#!/usr/bin/env python3
"""Verify RTW88 automatic Bluetooth coexistence wiring and absence of wifi-only override."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HAL88 = ROOT / 'rtw/hal_rtw88'


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def main() -> None:
    bridge = (HAL88 / 'Rtw88LinuxBridge.cpp').read_text()
    compat_c = (HAL88 / 'compat/rtw88_compat.c').read_text()
    compat_h = (HAL88 / 'compat/rtw88_compat.h').read_text()
    ns_h = (HAL88 / 'Rtw88Namespace.h').read_text()
    main_c = (HAL88 / 'driver/main.c').read_text()

    # 1. Never force-clear efuse.btcoex in frontend or compat.
    require('rtw88_force_wifi_only' not in bridge,
            'Rtw88LinuxBridge must not force wifi_only')
    require('rtw88_force_wifi_only' not in compat_c,
            'rtw88_compat.c must not define rtw88_force_wifi_only')
    require('rtw88_force_wifi_only' not in compat_h,
            'rtw88_compat.h must not declare rtw88_force_wifi_only')
    require('rtw88_force_wifi_only' not in ns_h,
            'Rtw88Namespace.h must not export rtw88_force_wifi_only')
    require('rtwdev->efuse.btcoex = 0' not in compat_c,
            'rtw88_compat.c must preserve hardware efuse.btcoex')

    # 2. Verify coexistence lifecycle notifications across connect/assoc/disassoc/powerdown.
    require('rtw_coex_connect_notify(rtwdev,' in compat_c,
            'rtw88_connect_hw_setup must notify coex before calibration/auth')
    require('BSS_CHANGED_BEACON_INT' in bridge,
            'rtw88LinuxAssociate must forward beacon interval to coex')
    require('rtw88_coex_media_disconnect(hw)' in bridge and
            'rtw_coex_media_status_notify(rtwdev, COEX_MEDIA_DISCONNECT)' in compat_c,
            'rtw88LinuxDisassociate must notify COEX_MEDIA_DISCONNECT')
    require('rtw88_coex_power_down(hw)' in bridge and
            'rtw_coex_ips_notify(rtwdev, COEX_IPS_ENTER)' in compat_c,
            'rtw88LinuxPowerDown must hand antenna control back to Bluetooth via COEX_IPS_ENTER')

    # 3. Verify private namespace isolation for all new compat exports.
    for sym in ('rtw88_coex_media_disconnect', 'rtw88_coex_power_down', 'rtw88_get_coex_state'):
        require(f'#define {sym} airportrtw88_{sym}' in ns_h,
                f'Missing airportrtw88_ namespace mapping for {sym}')

    # 4. Verify watchdog keeps coex traffic/BT counter updates without running dynamic PHY/LPS.
    require('if (rtw88_disable_watchdog_work && !rtwdev->efuse.btcoex)' in main_c,
            'rtw_watch_dog_work must allow coex traffic updates when efuse.btcoex is active')
    idx_coex = main_c.index('rtw_coex_active_query_bt_info(rtwdev);')
    idx_guard = main_c.index('if (rtw88_disable_watchdog_work)\n\t\tgoto unlock;', idx_coex)
    idx_phy = main_c.index('rtw_phy_dynamic_mechanism(rtwdev);', idx_coex)
    require(idx_coex < idx_guard < idx_phy,
            'rtw_watch_dog_work must exit before rtw_phy_dynamic_mechanism when disabled')

    print('PASS: RTW88 automatic Bluetooth coexistence lifecycle & isolation verified')


if __name__ == '__main__':
    main()
