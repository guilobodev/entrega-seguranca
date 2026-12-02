const express = require('express');
const crypto = require('crypto');

const API_SECRET = process.env.API_SECRET;
if (!API_SECRET) {
  throw new Error('Variavel de ambiente API_SECRET nao definida.');
}

const app = express();
app.use(express.json());

function criarHashSenha(senha) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(senha, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verificarSenha(senha, armazenado) {
  const [salt, hashOriginalHex] = armazenado.split(':');
  const hashDigitado = crypto.scryptSync(String(senha || ''), salt, 64);
  const hashOriginal = Buffer.from(hashOriginalHex, 'hex');
  return crypto.timingSafeEqual(hashDigitado, hashOriginal);
}

const usuarios = {
  alice: {
    nome: 'Alice Silva',
    senhaHash: criarHashSenha('senha123456'),
  },
};

app.post('/login', (req, res) => {
  const { usuario, senha } = req.body || {};
  const registro = usuarios[usuario];

  if (!registro || !verificarSenha(senha, registro.senhaHash)) {
    return res.status(401).json({ erro: 'Credenciais invalidas' });
  }

  const token = crypto
    .createHmac('sha256', API_SECRET)
    .update(usuario)
    .digest('hex');

  return res.json({ mensagem: 'Login realizado', token });
});

// Rota que simula um erro inesperado
app.get('/perfil', (req, res) => {
  throw new Error('Falha ao consultar perfil no banco: /srv/app/db/config.json');
});

// CORRECAO 3 (ASVS 16.5.1): Mensagem generica ao cliente, sem expor stack trace ou detalhes internos
app.use((err, req, res, next) => {
  console.error('[ERRO INTERNO]', err.message);
  res.status(500).json({
    erro: 'Erro interno do servidor',
  });
});

if (require.main === module) {
  const PORT = process.env.PORT || 3002;
  app.listen(PORT, () => {
    console.log(`Servidor (depois) rodando em http://localhost:${PORT}`);
  });
}

module.exports = app;
