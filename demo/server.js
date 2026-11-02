const express = require("express");

const app = express();

app.get("/search", (req, res) => {
  const term = req.query.q;
  res.send(`<h1>Results for ${term}</h1>`);
});

app.get("/profile", (req, res) => {
  const name = req.query.name || "guest";
  res.send("<p>Welcome back, " + name + "!</p>");
});

app.listen(3000, () => {
  console.log("Listening on http://localhost:3000");
});
