"""Real private-pipe acceptance; never touches a running Desktop or gateway."""
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch


@unittest.skipUnless(sys.platform == 'win32', 'Windows native pipe fixture')
class HostedWindowsListenerTests(unittest.TestCase):
    def test_wrong_image_is_rejected_and_next_same_image_peer_is_served(self):
        from bridge.clients.codex.desktop_host import _accepted_streams
        from bridge.platforms.windows import local_service as native
        from bridge.platforms.windows.transport import WindowsPipe
        pythonw = Path(sys.executable).with_name('pythonw.exe')
        if not pythonw.is_file():
            self.skipTest('pythonw.exe is required for a distinct peer image')
        endpoint = r'\\.\pipe\cmb-hosted-test-' + secrets.token_hex(16)
        listener = native.listener(endpoint)
        rejected, stopped = threading.Event(), threading.Event()
        errors, accepted = [], []
        require_peer = native.require_peer

        def verify(connection, **options):
            try:
                return require_peer(connection, **options)
            except PermissionError:
                rejected.set()
                raise

        def serve():
            try:
                stream = next(_accepted_streams(listener, stopped))
                accepted.append(True)
                stream.sendall(b'ok')
                stream.close()
            except Exception as exc:
                errors.append(exc)

        # A different executable in the same user/session must fail the real
        # image check. Keep it alive until the server closes its pipe.
        code = '''
import _winapi as api, sys
h = api.CreateFile(sys.argv[1], api.GENERIC_READ | api.GENERIC_WRITE, 0,
                   api.NULL, api.OPEN_EXISTING, api.FILE_FLAG_OVERLAPPED, 0)
try:
    op, error = api.ReadFile(h, 4, overlapped=True)
    if error == api.ERROR_IO_PENDING:
        api.WaitForMultipleObjects([op.event], False, 5000)
        op.cancel()
    op.GetOverlappedResult(True)
except OSError:
    pass
finally:
    api.CloseHandle(h)
'''
        child = None
        worker = threading.Thread(target=serve, daemon=True)
        try:
            with patch.object(native, 'require_peer', side_effect=verify):
                worker.start()
                child = subprocess.Popen([str(pythonw), '-c', code, endpoint],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW)
                self.assertTrue(rejected.wait(5), 'distinct image was not rejected')
                child.wait(timeout=5)
                self.assertEqual(child.returncode, 0)
                stream = WindowsPipe.connect(endpoint, timeout=3)
                try:
                    self.assertEqual(stream.recv(2, timeout=3), b'ok')
                finally:
                    stream.close()
                worker.join(5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(accepted, [True])
        finally:
            stopped.set()
            listener.close()
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
