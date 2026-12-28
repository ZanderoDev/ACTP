"""Exercise the pinned method, body and connection-close cases over real TCP."""
import http.client
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as home:
    server = subprocess.Popen([sys.argv[1], "--home", home, "serve", "--port", "0"],
                              stderr=subprocess.PIPE, text=True)
    try:
        address = server.stderr.readline().strip().split("http://")[-1]

        def check(method, expected, *, path="/mcp", body=None, origin="http://localhost"):
            client = http.client.HTTPConnection(address, timeout=3)
            try:
                client.request(method, path, body=body, headers={"Origin": origin})
                response = client.getresponse()
                data = response.read()
                assert response.status == expected, (method, path, response.status, data)
                assert response.will_close
                if method == "HEAD":
                    assert data == b""
            finally:
                client.close()

        for method in ("HEAD", "OPTIONS", "PATCH", "PUT"):
            check(method, 405)
            check(method, 403, origin="null")
        for method in ("GET", "DELETE", "PUT"):
            check(method, 405)
        check("POST", 401, body=b"{}")
        check("GET", 400, path="/health", body=b"fixture")
        check("DELETE", 400, body=b"fixture")
    finally:
        server.terminate()
        server.wait(timeout=5)

with tempfile.TemporaryDirectory() as home:
    server = subprocess.Popen([sys.argv[1], "--home", home, "serve", "--host", "::1", "--port", "0"],
                              stderr=subprocess.PIPE, text=True)
    try:
        address = server.stderr.readline().strip().split("http://")[-1]
        assert address.startswith("[::1]:"), address
        client = http.client.HTTPConnection(address, timeout=3)
        client.request("GET", "/health")
        response = client.getresponse()
        assert response.status == 200
        response.read()
        client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)
