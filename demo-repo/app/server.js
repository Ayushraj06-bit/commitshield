const http = require("http");
const _ = require("lodash");

const defaults = { greeting: "hello" };

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    const settings = _.merge({}, defaults, { name: url.searchParams.get("name") || "world" });
    res.setHeader("Content-Type", "text/plain");
    res.end(`${settings.greeting}, ${settings.name}\n`);
  })
  .listen(3000, "127.0.0.1");
