"""Runnable check for sf_detect. Skips if the local sample is absent
(samples are never committed). Run: python tests/test_detect.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import sf_detect  # noqa: E402

SAMPLE_CANDIDATES = [
    os.path.join(HERE, "..", "samples", "SigmaPlus.exe"),
    r"D:\Program Files (x86)\GsmServer\SigmaPlus\SigmaPlus.exe",
]


def find_sample():
    for p in SAMPLE_CANDIDATES:
        if os.path.isfile(p):
            return p
    return None


def test_sigmaplus_detected():
    s = find_sample()
    if not s:
        print("SKIP: no SigmaPlus.exe sample present")
        return
    install_dir = os.path.dirname(s)
    res = sf_detect.analyze(s, install_dir)
    assert res["score"] >= 60, "score too low: %d" % res["score"]
    assert res["runtime_dll"] == "cyvywuwi.dll", res["runtime_dll"]
    assert res["sdk_confirmed"], "ProtectSDK not confirmed"
    print("OK: SigmaPlus.exe -> StarForce detected (score %d, runtime %s)"
          % (res["score"], res["runtime_dll"]))


if __name__ == "__main__":
    test_sigmaplus_detected()
    print("all checks passed")
