const http = require("http");
const _ = require("lodash");

const defaults = { greeting: "hello" };

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    res.setHeader("Content-Type", "text/plain");
    if (url.pathname === "/calc") {
      // VULNERABLE BRANCH: evaluates user input.
      res.end(String(eval(url.searchParams.get("expr"))));
      return;
    }
    const settings = _.merge({}, defaults, { name: url.searchParams.get("name") || "world" });
    res.end(`${settings.greeting}, ${settings.name}\n`);
  })
  .listen(3000, "127.0.0.1");
