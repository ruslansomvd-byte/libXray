import os.path
import subprocess

from app.cmd import (
    create_dir_if_not_exists,
    delete_file_if_exists,
    delete_dir_if_exists,
)

LIBXRAY_MOD_NAME = "github.com/xtls/libxray"
XRAY_CORE_MOD_NAME = "github.com/xtls/xray-core"
LOCAL_XRAY_CORE_DIR_NAME = "Xray-core"


def go_mod_xray_core_version(lib_dir: str) -> str:
    """Версия github.com/xtls/xray-core из go.mod (единственный источник правды)."""
    with open(os.path.join(lib_dir, "go.mod")) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in (XRAY_CORE_MOD_NAME, "require") and XRAY_CORE_MOD_NAME in parts:
                return parts[parts.index(XRAY_CORE_MOD_NAME) + 1]
    return ""


class Builder(object):
    def __init__(self, build_dir: str, use_local_xray_core: bool = False):
        self.build_dir = build_dir
        self.lib_dir = os.path.abspath(os.path.join(self.build_dir, ".."))
        self.use_local_xray_core = use_local_xray_core
        self.xray_core_replace_path = f"../{LOCAL_XRAY_CORE_DIR_NAME}"
        self.xray_core_dir = os.path.abspath(
            os.path.join(self.lib_dir, self.xray_core_replace_path)
        )
        self._go_env_snapshot = None

    def snapshot_go_env(self):
        paths = [
            os.path.join(self.lib_dir, "go.mod"),
            os.path.join(self.lib_dir, "go.sum"),
        ]
        snapshot = {}
        for path in paths:
            if not os.path.exists(path):
                snapshot[path] = None
                continue
            with open(path, "rb") as file:
                snapshot[path] = file.read()
        self._go_env_snapshot = snapshot

    def restore_go_env(self):
        if self._go_env_snapshot is None:
            return
        snapshot = self._go_env_snapshot
        for path, content in snapshot.items():
            if content is None:
                delete_file_if_exists(path)
                continue
            with open(path, "wb") as file:
                file.write(content)
        self._go_env_snapshot = None

    def clean_lib_files(self, files: list[str]):
        for file in files:
            file_path = os.path.join(self.lib_dir, file)
            delete_file_if_exists(file_path)

    def clean_lib_dirs(self, dirs: list[str]):
        for dir_name in dirs:
            dir_path = os.path.join(self.lib_dir, dir_name)
            delete_dir_if_exists(dir_path)

    def prepare_xray_core(self):
        if self.use_local_xray_core:
            if not os.path.isdir(self.xray_core_dir):
                raise Exception(f"local Xray-core dir not found: {self.xray_core_dir}")

    def init_go_env(self):
        os.chdir(self.lib_dir)
        if not os.path.exists(os.path.join(self.lib_dir, "go.mod")):
            ret = subprocess.run(["go", "mod", "init", LIBXRAY_MOD_NAME])
            if ret.returncode != 0:
                raise Exception("go mod init failed")

        if self.use_local_xray_core:
            ret = subprocess.run(
                [
                    "go",
                    "mod",
                    "edit",
                    f"-replace={XRAY_CORE_MOD_NAME}={self.xray_core_replace_path}",
                ]
            )
            if ret.returncode != 0:
                raise Exception("go mod edit replace failed")
        else:
            ret = subprocess.run(
                ["go", "mod", "edit", f"-dropreplace={XRAY_CORE_MOD_NAME}"]
            )
            if ret.returncode != 0:
                raise Exception("go mod edit dropreplace failed")

            # SFERA 17.11.2026: версию ядра задаёт ТОЛЬКО go.mod. Раньше здесь
            # был принудительный `go get` на зашитую версию (v26.10.17) -- сборка
            # молча откатывала ядро на 26.10.17 (так ушла 4.2.14 со старым
            # ядром). Теперь версия из go.mod проверяется до и после подготовки.
            wanted = go_mod_xray_core_version(self.lib_dir)
            if not wanted:
                raise Exception("go.mod: нет github.com/xtls/xray-core")

        ret = subprocess.run(
            [
                "go",
                "mod",
                "tidy",
            ]
        )
        if ret.returncode != 0:
            raise Exception("go mod tidy failed")
        if not self.use_local_xray_core:
            got = go_mod_xray_core_version(self.lib_dir)
            if got != wanted:
                raise Exception(f"xray-core сменился при подготовке: {wanted} -> {got}")
            print(f"SFERA: xray-core {got}", flush=True)

    def download_geo(self):
        os.chdir(self.lib_dir)
        main_path = os.path.join("download_geo", "main.go")
        ret = subprocess.run(["go", "run", main_path])
        if ret.returncode != 0:
            raise Exception("download_geo failed")

    def prepare_gomobile(self):
        requested_version = os.environ.get("LIBXRAY_GOMOBILE_VERSION") or "latest"
        result = subprocess.run(
            [
                "go",
                "list",
                "-m",
                "-f",
                "{{.Version}}",
                f"golang.org/x/mobile@{requested_version}",
            ],
            capture_output=True,
            text=True,
        )
        version = result.stdout.strip()
        if result.returncode != 0 or not version:
            raise Exception("resolve gomobile version failed")

        ret = subprocess.run(
            [
                "go",
                "get",
                "-tool",
                f"golang.org/x/mobile/cmd/gobind@{version}",
            ]
        )
        if ret.returncode != 0:
            raise Exception("add gobind tool dependency failed")

        ret = subprocess.run(
            [
                "go",
                "install",
                f"golang.org/x/mobile/cmd/gomobile@{version}",
            ]
        )
        if ret.returncode != 0:
            raise Exception("go install gomobile failed")
        ret = subprocess.run(["gomobile", "init"])
        if ret.returncode != 0:
            raise Exception("gomobile init failed")

    def prepare_static_lib(self):
        main_file = os.path.join(self.lib_dir, "cgo_bridge", "main.go")
        if not os.path.isfile(main_file):
            raise Exception("cgo bridge entrypoint is missing")

    def main_package(self) -> str:
        return "./cgo_bridge"

    def build_desktop_bin(self, file_name: str):
        output_dir = os.path.join(self.lib_dir, "bin")
        create_dir_if_not_exists(output_dir)
        output_file = os.path.join(output_dir, file_name)
        run_env = os.environ.copy()
        run_env["CGO_ENABLED"] = "0"
        cmd = [
            "go",
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags",
            "-s -w -buildid=",
            f"-o={output_file}",
            "./desktop_bin",
        ]
        print(cmd)
        ret = subprocess.run(cmd, cwd=self.lib_dir, env=run_env)
        if ret.returncode != 0:
            raise Exception("build_desktop_bin failed")

    def before_build(self):
        self.prepare_xray_core()
        self.init_go_env()
        self.download_geo()

    def build(self):
        pass
