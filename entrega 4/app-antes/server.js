const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// VULNERABILIDADE 2 (ASVS 13.3.1): Segredo fixo (hardcoded) no codigo-fonte
const API_SECRET = 'segredo-super-fixo-12345';

// Banco de usuarios em memoria (apenas para demonstracao em laboratorio)
// VULNERABILIDADE 4 (ASVS 11.4.1 / 11.4.2): Senha armazenada com MD5 sem salt
const usuarios = {
  alice: {
    nome: 'Alice Silva',
    senhaHash: crypto.createHash('md5').update('senha123456').digest('hex'),
  },
};

// Rota de login
app.post('/login', (req, res) => {
  const { usuario, senha } = req.body || {};
  const registro = usuarios[usuario];

  if (!registro) {
    return res.status(401).json({ erro: 'Credenciais invalidas' });
  }

  // Comparacao direta de hash MD5 (inseguro)
  const hashDigitado = crypto.createHash('md5').update(String(senha || '')).digest('hex');
  if (hashDigitado !== registro.senhaHash) {
    return res.status(401).json({ erro: 'Credenciais invalidas' });
  }

  // Token simples usando segredo hardcoded
  const token = crypto
    .createHmac('sha256', API_SECRET)
    .update(usuario)
    .digest('hex');

  return res.json({ mensagem: 'Login realizado', token });
});

// Rota que simula um erro inesperado para demonstrar exposicao de stack trace
app.get('/perfil', (req, res) => {
  throw new Error('Falha ao consultar perfil no banco: /srv/app/db/config.json');
});

// VULNERABILIDADE 3 (ASVS 16.5.1): Tratador de erro expoe stack trace ao cliente
app.use((err, req, res, next) => {
  res.status(500).json({
    erro: err.message,
    stack: err.stack,
  });
});

if (require.main === module) {
  const PORT = 3001;
  app.listen(PORT, () => {
    console.log(`Servidor (antes) rodando em http://localhost:${PORT}`);
  });
}

module.exports = app;
