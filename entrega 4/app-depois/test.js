const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

process.env.API_SECRET = 'segredo-de-teste-local-nao-usar-em-producao';
const app = require('./server');

function request(server, method, urlPath, body) {
  return new Promise((resolve, reject) => {
    const { port } = server.address();
    const data = body ? JSON.stringify(body) : null;
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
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

test('Reteste 1 (ASVS 16.5.1): erro inesperado nao expoe stack trace nem caminho interno', async () => {
  const server = app.listen(0);
  try {
    const res = await request(server, 'GET', '/perfil');
    assert.equal(res.status, 500);
    assert.equal(res.body.erro, 'Erro interno do servidor');
    assert.equal(res.body.stack, undefined);
  } finally {
    server.close();
  }
});

test('Reteste 2 (ASVS 11.4.2): login seguro com scrypt + timingSafeEqual', async () => {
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

    const unknown = await request(server, 'POST', '/login', {
      usuario: 'bob',
      senha: 'senha123456',
    });
    assert.equal(unknown.status, 401);
  } finally {
    server.close();
  }
});

test('Reteste 3 (ASVS 13.3.1 e 11.4.1): codigo-fonte nao contem segredo fixo nem MD5', () => {
  const codigo = fs.readFileSync(path.join(__dirname, 'server.js'), 'utf8');
  assert.equal(codigo.includes('segredo-super-fixo-12345'), false);
  assert.equal(codigo.includes("'md5'"), false);
});
