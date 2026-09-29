const http = require("http");
const _ = require("lodash");

const defaults = { greeting: "hello" };

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    res.setHeader("Content-Type", "text/plain");
    if (url.pathname === "/calc") {
      // FIXED: add two numbers instead of evaluating arbitrary input.
      const sum = Number(url.searchParams.get("a")) + Number(url.searchParams.get("b"));
      res.end(Number.isFinite(sum) ? String(sum) : "invalid numbers");
      return;
    }
    const settings = _.merge({}, defaults, { name: url.searchParams.get("name") || "world" });
    res.end(`${settings.greeting}, ${settings.name}\n`);
  })
  .listen(3000, "127.0.0.1");
