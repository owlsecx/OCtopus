from __future__ import annotations

from .optional_deps import geoip2_db

from typing import Dict, Optional

from .color_engine import C, clr
from .optional_deps import GEOIP_OK

class GeoLookup:
    def __init__(self, db_path: Optional[str]):
        self._reader = None
        self._cache: Dict[str, str] = {}
        if db_path and GEOIP_OK:
            try:
                self._reader = geoip2_db.Reader(db_path)
            except Exception as e:
                print(clr(f"  [!] GeoIP DB failed: {e}", C.YELLOW))

    def lookup(self, ip: str) -> Optional[str]:
        if not self._reader:
            return None
        if ip in self._cache:
            return self._cache[ip]
        try:
            r  = self._reader.city(ip)
            cc = r.country.iso_code or "??"
            city = r.city.name or ""
            result = f"{cc}/{city}" if city else cc
            self._cache[ip] = result
            return result
        except Exception:
            self._cache[ip] = None
            return None
