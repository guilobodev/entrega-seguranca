const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const app = require('./server');

function request(server, method, path, body) {
  return new Promise((resolve, reject) => {
    const { port } = server.address();
    const data = body ? JSON.stringify(body) : null;
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers: data
          ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
          : {},
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => (raw += chunk));
        res.on('end', () => {
          resolve({ status: res.statusCode, body: JSON.parse(raw) });
        });
      }
    );
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

test('Auditoria ANTES: evidencia exposicao de stack trace em /perfil', async () => {
  const server = app.listen(0);
  try {
    const res = await request(server, 'GET', '/perfil');
    assert.equal(res.status, 500);
    // Na versao vulneravel, o stack trace vaza na resposta
    assert.ok(res.body.stack, 'Esperava vazamento de stack trace na versao ANTES');
  } finally {
    server.close();
  }
});

test('Auditoria ANTES: login funciona mesmo usando MD5 fraco', async () => {
  const server = app.listen(0);
  try {
    const ok = await request(server, 'POST', '/login', {
      usuario: 'alice',
      senha: 'senha123456',
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.body.token);

    const fail = await request(server, 'POST', '/login', {
      usuario: 'alice',
      senha: 'errada',
    });
    assert.equal(fail.status, 401);
  } finally {
    server.close();
  }
});
