
from urllib.parse import parse_qs, urlparse

from server import CryptoLabHandler


class handler(CryptoLabHandler):

    def _restore_route(self):
        parsed = urlparse(self.path)
        route = parse_qs(parsed.query).get("route", [None])[0]

        if route == "__home":
            self.path = "/"
        elif route is not None:
            self.path = "/api/" + route.lstrip("/")

    def do_GET(self):
        self._restore_route()
        super().do_GET()

    def do_POST(self):
        self._restore_route()
        super().do_POST()
