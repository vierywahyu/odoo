# Apache ECharts 5.5.1

Vendored, not fetched: the store serves the module from its own files, and a cockpit must not depend on a CDN being
reachable from the customer's network.

* Upstream: https://github.com/apache/echarts (v5.5.1)
* Licence: Apache License 2.0, see `LICENSE` and `NOTICE` beside this file (they travel with the library).

`echarts.min.js` is NOT in the backend asset bundle (about 1 MB). The cockpits load it on demand with `loadJS()`
from `@web/core/assets` (`static/src/core/echarts.js`), cached for the rest of the session.
