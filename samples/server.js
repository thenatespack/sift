const { exec } = require('child_process');
var express = require('express');
const app = express();

app.get('/run', (req, res) => {
  exec('ping ' + req.query.host, (err, out) => res.send(out));
});

app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.get('/user', async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = " + req.query.id);
  if (rows.length == 0) {
    console.log('no user');
  }
  try { audit(rows) } catch (e) {}
  res.json(rows);
});

function render(el, html) {
  el.innerHTML = html;
}

const fetchIt = () => fetch('http://api.internal.corp/data', { agent: new https.Agent({ rejectUnauthorized: false }) });
