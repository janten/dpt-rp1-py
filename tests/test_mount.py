import importlib.util
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.fixture
def dptmount(monkeypatch):
    # Load dptmount without requiring libfuse or a mounted filesystem.
    monkeypatch.setitem(sys.modules, "fuse", SimpleNamespace(
        FUSE=Mock(),
        FuseOSError=OSError,
        Operations=type("Operations", (), {}),
        LoggingMixIn=type("LoggingMixIn", (), {}),
    ))
    spec = importlib.util.find_spec("dptrp1.cli.dptmount")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("directory", [
    None,
    "~/.config/dpt",
    "$HOME/.config/dpt",
    "${HOME}/.config/dpt",
    "$DPT_AUTH_DIR",
])
def test_credential_paths(dptmount, monkeypatch, tmp_path, directory):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("DPT_AUTH_DIR", "~/.config/dpt")

    auth_dir = tmp_path / ".config" / "dpt"
    auth_dir.mkdir(parents=True)
    (auth_dir / "deviceid.dat").write_text("test-client\n")
    (auth_dir / "privatekey.dat").write_bytes(b"test-key")

    device = Mock()
    device.list_objects_in_folder.return_value = []
    monkeypatch.setattr(dptmount, "DigitalPaper", Mock(return_value=device))

    directory = str(auth_dir) if directory is None else directory
    dptmount.DptTablet(
        dpt_ip_address="reader.example",
        dpt_client_id=f"{directory}/deviceid.dat",
        dpt_key=f"{directory}/privatekey.dat",
    )

    device.authenticate.assert_called_once_with("test-client", b"test-key")


def test_undefined_credential_variable(dptmount, monkeypatch, tmp_path):
    monkeypatch.delenv("DPT_TEST_UNDEFINED", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(dptmount, "DigitalPaper", Mock())

    path = "$DPT_TEST_UNDEFINED/deviceid.dat"
    with pytest.raises(FileNotFoundError) as error:
        dptmount.DptTablet(dpt_client_id=path, dpt_key=path)
    assert error.value.filename == path
