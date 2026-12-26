# A small web app for the rollout tests. The file "mode" next to it says how
# this version behaves.
import http.server, os, random, sys, time

mode = open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "mode")).read().split()
if mode[1] == "crash":
    time.sleep(3)
    sys.exit(7)


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ready = self.path == "/ready"
        if mode[1] == "slow" and not ready:
            time.sleep(0.08)
        bad = mode[1] == "errors" and not ready and random.random() < 0.5
        self.send_response(500 if bad else 200)
        self.end_headers()
        self.wfile.write(mode[0].encode())

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), App).serve_forever()
