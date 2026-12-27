"""The governed tarpit must bound OUR cost: caps deny the slot, never sleep."""
import time

from agenttrap import tarpit


def test_per_ip_cap_denies_without_sleeping():
    gov = tarpit.Governor(max_total=100, max_per_ip=1)
    # occupy the single per-IP slot in a background thread
    import threading
    held = threading.Event()
    release = threading.Event()

    def hold():
        gov._acquire("1.2.3.4")
        held.set()
        release.wait()
        gov._release("1.2.3.4")

    t = threading.Thread(target=hold)
    t.start()
    held.wait()
    start = time.time()
    slowed = gov.sleep("1.2.3.4", depth=5)   # second concurrent req for same IP
    assert slowed is False                    # denied -> no sleep
    assert time.time() - start < 0.05
    release.set()
    t.join()


def test_global_cap_denies():
    gov = tarpit.Governor(max_total=0, max_per_ip=10)
    assert gov.sleep("9.9.9.9", depth=1) is False


def test_delay_is_bounded():
    assert tarpit.delay_for(0) <= tarpit.MAX_DELAY_S
    assert tarpit.delay_for(10_000) == tarpit.MAX_DELAY_S
