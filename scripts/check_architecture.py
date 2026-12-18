#!/usr/bin/env python3
"""Check declared dependency and feature boundaries without resolving packages."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "http-lattice"
MODEL = FACADE + "-model"
PLATFORM = FACADE + "-platform"
HTTP1 = FACADE + "-http1"
HTTP2 = FACADE + "-http2"
HTTP3_WIRE = FACADE + "-http3-wire"
HTTP3 = FACADE + "-http3"
QUIC_PLATFORM = "quic-lattice-platform"
QUIC_MODEL = "quic-lattice-model"
HPACK = FACADE + "-hpack"
ASYNC = "async-lattice"
TLS = "tls-lattice"
TRANSPORT = "transport-lattice"
PLATFORMS = ("linux", "windows", "macos")
LINUX = 'cfg(target_os = "linux")'
NATIVE = "cfg(any(" + ", ".join(f'target_os = "{os}"' for os in PLATFORMS) + "))"


REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
FOUNDATIONS = {"async-lattice": "0.5.0", "mem-materia": "0.5.0", "cap-potentia": "0.1.0"}
REQUIRED_FOUNDATIONS = {"async-lattice", "async-lattice-core", "mem-materia-core",
                        "cap-potentia-core"}


def foundation_version(name):
    for family, version in FOUNDATIONS.items():
        if name == family or name.startswith(family + "-"):
            return version
    return None


def resolved_violations(metadata):
    """Reject multiple, obsolete or non-registry foundation identities."""
    errors = []
    by_name = {}
    for package in metadata["packages"]:
        name = package["name"]
        expected = foundation_version(name)
        if expected is None:
            continue
        by_name.setdefault(name, []).append(package)
        if package["version"] != expected or package["source"] != REGISTRY_SOURCE:
            errors.append(f"{name}: expected registry {expected}, got {package['id']}")
    for name in sorted(REQUIRED_FOUNDATIONS - by_name.keys()):
        errors.append(f"{name}: missing resolved foundation")
    for name, packages in sorted(by_name.items()):
        if len(packages) != 1:
            errors.append(f"{name}: multiple resolved identities")
    return errors


def resolved_fixture():
    return {"packages": [
        {"name": name, "version": foundation_version(name), "source": REGISTRY_SOURCE,
         "id": name + "@" + foundation_version(name)}
        for name in sorted(REQUIRED_FOUNDATIONS)
    ]}


def edge(name, cfg=None, optional=False, kind="normal"):
    return name, cfg, optional, kind


TEST_EDGES = {
    codec: {edge(name, target, kind="dev") for name in (ASYNC, TRANSPORT)}
    for codec, target in ((HTTP1, LINUX), (HTTP2, NATIVE))
}
POLICY = {
    MODEL: set(),
    HPACK: {edge(MODEL)},
    HTTP3_WIRE: {edge(QUIC_MODEL), edge(MODEL)},
    HTTP3: {edge(ASYNC), edge(MODEL), edge(PLATFORM), edge(HTTP3_WIRE),
            edge(QUIC_MODEL), edge(QUIC_PLATFORM)},
    PLATFORM: {edge(ASYNC), edge(MODEL), edge(TRANSPORT, optional=True),
               edge(TLS, optional=True)},
    HTTP1: {edge(ASYNC), edge(MODEL), edge(PLATFORM)} | TEST_EDGES[HTTP1],
    HTTP2: {edge(ASYNC, optional=True), edge(PLATFORM, optional=True),
            edge(HPACK), edge(MODEL)} | TEST_EDGES[HTTP2],
    FACADE: {edge(MODEL), edge(PLATFORM),
             *(edge(name, optional=True) for name in (HTTP1, HTTP2, HTTP3_WIRE, HTTP3, HPACK))},
}
FEATURES = {
    HTTP3: {},
    PLATFORM: {"tcp": {f"dep:{TRANSPORT}"}, "tls": {"tcp", f"dep:{TLS}"},
               **{os: {f"{ASYNC}/{os}", f"{TRANSPORT}?/{os}", f"{TLS}?/{os}"}
                  for os in PLATFORMS}},
    HTTP1: {"tls": {f"{PLATFORM}/tls"},
            **{os: {f"{PLATFORM}/{os}", f"{ASYNC}/{os}"} for os in PLATFORMS}},
    HTTP2: {"client": {f"dep:{ASYNC}", f"dep:{PLATFORM}"}, "server": {f"dep:{ASYNC}"},
            **{os: {f"{ASYNC}?/{os}", f"{PLATFORM}?/{os}"} for os in PLATFORMS}},
    FACADE: {"http1": {f"dep:{HTTP1}"}, "http2": {f"dep:{HTTP2}", f"{HTTP2}/client", "hpack"},
             "http2-server": {"http2", f"{HTTP2}/server"}, "hpack": {f"dep:{HPACK}"},
             "http3-wire": {f"dep:{HTTP3_WIRE}"},
             "http3": {f"dep:{HTTP3}", "http3-wire"},
             "tls": {"http1", f"{HTTP1}/tls"},
             **{os: {f"{PLATFORM}/{os}", f"{HTTP1}?/{os}", f"{HTTP2}?/{os}"}
                for os in PLATFORMS}},
}
DEP_FEATURES = {
    (HTTP1, edge(PLATFORM)): {"tcp"},
    (HTTP2, edge(PLATFORM, optional=True)): {"tcp"},
    **{(codec, key): {"native"} for codec, edges in TEST_EDGES.items() for key in edges},
}
NO_DEFAULTS = {
    (HTTP3_WIRE, edge(QUIC_MODEL)),
    (HTTP3, edge(ASYNC)), (HTTP3, edge(QUIC_MODEL)), (HTTP3, edge(QUIC_PLATFORM)),
    (PLATFORM, edge(ASYNC)), (PLATFORM, edge(TRANSPORT, optional=True)),
    (PLATFORM, edge(TLS, optional=True)), (HTTP1, edge(ASYNC)),
    (HTTP2, edge(ASYNC, optional=True)), (FACADE, edge(HTTP1, optional=True)),
    *((codec, key) for codec, edges in TEST_EDGES.items() for key in edges),
}


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(POLICY.keys() - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs boundary review")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        seen = set()
        for dep in package["dependencies"]:
            other = dep["name"]
            key = edge(other, dep["target"], dep["optional"], dep["kind"] or "normal")
            if key not in POLICY[name]:
                errors.append(f"{name}: forbidden dependency {key!r} ({dep['kind']})")
                continue
            if key in seen:
                errors.append(f"{name}: duplicate dependency {key!r}")
            seen.add(key)
            if other in POLICY:
                if other not in by_name:
                    errors.append(f"{name}: missing workspace target {other}")
                else:
                    expected = Path(by_name[other]["manifest_path"]).parent
                    actual = dep.get("path")
                    if actual is None or Path(actual).resolve() != expected.resolve():
                        errors.append(f"{name}: {other} must refer to its workspace member")
            version = foundation_version(other)
            if version is not None:
                if (dep.get("source") != REGISTRY_SOURCE
                        or dep.get("req") != f"={version}"
                        or dep.get("path") is not None
                        or dep.get("registry") is not None):
                    errors.append(f"{name}: {other} must use exact crates.io {version}")
            expected = DEP_FEATURES.get((name, key), set())
            if set(dep["features"]) != expected:
                errors.append(f"{name}: unexpected feature requests on {other}")
            if dep["uses_default_features"] != ((name, key) not in NO_DEFAULTS):
                errors.append(f"{name}: unexpected default feature policy on {other}")
        for key in sorted(POLICY[name] - seen, key=repr):
            errors.append(f"{name}: required dependency declaration missing: {key!r}")
        actual = {key: set(value) for key, value in package["features"].items()}
        if not actual.get("default"):
            actual.pop("default", None)
        expected = FEATURES.get(name, {})
        for feature in sorted(actual.keys() | expected.keys()):
            if actual.get(feature) != expected.get(feature):
                errors.append(f"{name}: feature {feature!r} differs from policy")
    return errors


def fixture():
    packages = [
        {
            "id": name, "name": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "kind": None if kind == "normal" else kind, "optional": opt, "target": cfg,
                 "features": sorted(DEP_FEATURES.get((name, edge(dep, cfg, opt, kind)), set())),
                 "uses_default_features": (name, edge(dep, cfg, opt, kind)) not in NO_DEFAULTS,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None,
                 "source": REGISTRY_SOURCE if foundation_version(dep) else None,
                 "req": f"={foundation_version(dep)}" if foundation_version(dep) else "*",
                 "registry": None}
                for dep, cfg, opt, kind in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value)
                         for key, value in FEATURES.get(name, {}).items()},
        }
        for name, edges in POLICY.items()
    ]
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def dependency(self, name, other):
        return next(d for d in self.package(name)["dependencies"] if d["name"] == other)

    def test_allowed(self):
        self.package(FACADE)["features"]["default"] = []
        self.assertEqual(violations(self.data), [])

    def test_model_external_dependency(self):
        self.package(MODEL)["dependencies"].append({
            "name": "async-lattice", "kind": None, "optional": True, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_platform_reverse_edge(self):
        self.package(PLATFORM)["dependencies"].append({
            "name": FACADE, "kind": None, "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_build_and_dev_require_review(self):
        for kind in ("build", "dev"):
            with self.subTest(kind=kind):
                data = fixture()
                next(p for p in data["packages"] if p["name"] == MODEL)["dependencies"].append({
                    "name": "libc", "kind": kind, "optional": False, "target": None,
                })
                self.assertTrue(any("forbidden" in e for e in violations(data)))

    def test_external_shadow(self):
        self.dependency(FACADE, MODEL)["path"] = None
        self.assertTrue(any("workspace member" in e for e in violations(self.data)))

    def test_missing_edge(self):
        self.package(PLATFORM)["dependencies"].clear()
        self.assertTrue(any("declaration missing" in e for e in violations(self.data)))

    def test_default_features(self):
        self.package(FACADE)["features"]["default"] = ["linux"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_new_feature(self):
        self.package(FACADE)["features"]["unreviewed"] = ["linux"]
        self.assertTrue(any("feature 'unreviewed'" in e for e in violations(self.data)))

    def test_dependency_features(self):
        self.dependency(FACADE, MODEL)["features"] = ["extra"]
        self.assertTrue(any("feature requests" in e for e in violations(self.data)))

    def test_unknown_member(self):
        self.data["packages"].append({"id": "extra", "name": "extra"})
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("boundary review" in e for e in violations(self.data)))

    def test_hpack_no_runtime(self):
        self.package(HPACK)["dependencies"].append({
            "name": ASYNC, "kind": None, "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_http3_wire_does_not_expose_the_quic_client(self):
        self.package(FACADE)["features"]["http3-wire"].append(f"dep:{HTTP3}")
        self.assertTrue(any("http3-wire" in e for e in violations(self.data)))

    def test_http3_wire_is_portable_and_opt_in(self):
        self.package(HTTP3_WIRE)["dependencies"].append({
            "name": ASYNC, "kind": None, "optional": False, "target": None,
        })
        self.package(FACADE)["features"]["default"] = ["http3-wire"]
        errors = violations(self.data)
        self.assertTrue(any("forbidden" in e for e in errors))
        self.assertTrue(any("feature 'default'" in e for e in errors))

    def test_http2_sans_io(self):
        dep = next(d for d in self.package(HTTP2)["dependencies"]
                   if d["name"] == ASYNC and d["kind"] is None)
        dep["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_http2_platform_optional(self):
        self.dependency(HTTP2, PLATFORM)["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_http2_weak_platform(self):
        self.package(HTTP2)["features"]["linux"] = [f"{ASYNC}/linux", f"{PLATFORM}?/linux"]
        self.assertTrue(any("feature 'linux'" in e for e in violations(self.data)))

    def test_http2_server_does_not_enable_client(self):
        self.package(HTTP2)["features"]["server"].append("client")
        self.assertTrue(any("feature 'server'" in e for e in violations(self.data)))

    def test_tls_optional(self):
        self.dependency(PLATFORM, TLS)["optional"] = False
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_http1_defaults(self):
        self.dependency(FACADE, HTTP1)["uses_default_features"] = True
        self.assertTrue(any("default feature policy" in e for e in violations(self.data)))

    def test_foundation_registry_release(self):
        for source, req in ((None, "=0.5.0"), (REGISTRY_SOURCE, "=0.3.0"),
                            (REGISTRY_SOURCE, "^0.5.0")):
            with self.subTest(source=source, req=req):
                self.data = fixture()
                dep = self.dependency(PLATFORM, ASYNC)
                dep.update(source=source, req=req)
                self.assertTrue(any("exact crates.io" in e for e in violations(self.data)))

    def test_resolved_foundations(self):
        self.assertEqual(resolved_violations(resolved_fixture()), [])
        for field, value in (("version", "0.3.0"), ("source", None)):
            with self.subTest(field=field):
                data = resolved_fixture()
                package = next(p for p in data["packages"] if p["name"] == "cap-potentia-core")
                package[field] = value
                self.assertTrue(resolved_violations(data))

    def test_resolved_duplicate_and_missing_foundation(self):
        data = resolved_fixture()
        data["packages"].append(dict(data["packages"][0]))
        self.assertTrue(any("multiple resolved identities" in e for e in resolved_violations(data)))
        data["packages"].clear()
        self.assertTrue(any("missing resolved foundation" in e for e in resolved_violations(data)))

    def test_transport_native_test_only(self):
        for codec in TEST_EDGES:
            for field in ("kind", "target"):
                with self.subTest(codec=codec, field=field):
                    self.data = fixture()
                    self.dependency(codec, TRANSPORT)[field] = None
                    self.assertTrue(any("forbidden" in e for e in violations(self.data)))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--resolved", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    flags = ["--all-features"] if args.resolved else ["--no-deps"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", *flags],
        cwd=ROOT, text=True,
    ))
    errors = resolved_violations(metadata) if args.resolved else violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if args.resolved:
        print("Resolved Async, Materia and Cap Potentia identities verified.")
    else:
        print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
