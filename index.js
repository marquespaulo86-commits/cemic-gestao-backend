// ═══════════════════════════════════════════════════════
// LENGLISH — Backend v2.0
// Node.js + Express + PostgreSQL + Resend (OTP)
// Deploy: Railway (lenglish-server)
// ═══════════════════════════════════════════════════════

const express    = require('express');
const { Pool }   = require('pg');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const cors       = require('cors');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const { Resend } = require('resend');

const app    = express();
app.set('trust proxy', 1);
const PORT   = process.env.PORT || 3000;
const resend = new Resend(process.env.RESEND_API_KEY);

// Duração total do programa — denominador do progresso do aluno.
const TOTAL_SEMANAS_PROGRAMA = 16;
// Semanas com conteúdo publicado — controla a visibilidade de conteúdo.
// Sobe para 16 quando a Semana 16 for publicada; evita exibir semana vazia.
const SEMANAS_PUBLICADAS = 16;

// ── Turmas ──────────────────────────────────────────
// Turma dos novos credenciamentos e a data-base da Week 1 dessa turma.
// NULL em usuarios = Turma 1 (legado). Para abrir uma nova turma: acrescente a data
// em TURMA_DATAS e aponte TURMA_ATUAL para ela.
const TURMA_DATAS  = { 1: '2026-06-02', 2: '2026-09-13', 3: '2026-12-21' };
const TURMA_ATUAL  = 3;
const TURMA_INICIO = TURMA_DATAS[TURMA_ATUAL];

// ── DB ───────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 30000,
  max: 10,
});

// ── MIDDLEWARE ───────────────────────────────────────
app.use(helmet());
app.use(cors({
  origin: function(origin, callback) {
    // M2: Requisições sem origin só em desenvolvimento
    // Em produção, browsers sempre enviam origin; sem origin = ferramenta externa
    if (!origin) {
      if (process.env.NODE_ENV !== 'production') return callback(null, true);
      return callback(new Error('Origin obrigatória'), false);
    }
    const allowed = [
      'https://lenglish.com.br',
      'https://www.lenglish.com.br',
      'http://localhost:3000',
      'http://localhost:5500',
    ];
    if (allowed.includes(origin) || /\.netlify\.app$/.test(origin)) {
      return callback(null, true);
    }
    // Permitir qualquer subpath do domínio lenglish
    if (/^https?:\/\/(www\.)?lenglish\.com\.br/.test(origin)) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  credentials: true,
}));
app.use(express.json({ limit: '16mb' })); // áudio de fala (base64) pode passar de 2mb em respostas longas

// Chave de rate limit: por ALUNO (id do token JWT) quando autenticado; senao por IP.
// Numa escola os alunos compartilham o mesmo IP (NAT), entao chavear por IP faria a
// turma inteira dividir o mesmo limite — foi o que travava a reproducao de audio.
// Normaliza o IP para a chave do rate-limit. No express-rate-limit v7, devolver um
// IPv6 cru lança ERR_ERL_KEY_GEN_IPV6 (derruba requisições IPv6 com 500). Usamos o
// ipKeyGenerator oficial quando disponível; senão, prefixamos (nunca igual ao IP cru).
function chaveIP(ip) {
  try { if (rateLimit && typeof rateLimit.ipKeyGenerator === 'function') return rateLimit.ipKeyGenerator(ip); } catch (_) {}
  return 'ip:' + (ip || 'x');
}
function chaveRate(req) {
  try {
    const auth = req.headers['authorization'] || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (token) {
      const dec = jwt.verify(token, process.env.JWT_SECRET);
      if (dec && dec.id) return 'u' + dec.id;
    }
  } catch (_) {}
  return chaveIP(req.ip);
}

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 500,
  keyGenerator: chaveRate,
  message: { error: 'Muitas requisições. Tente novamente em 15 minutos.' },
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyGenerator: (req) => (req.body && req.body.codigo) ? ('c' + String(req.body.codigo).toUpperCase().trim()) : chaveIP(req.ip),
  message: { error: 'Muitas tentativas. Tente novamente em 15 minutos.' },
});

// M5: Limiters específicos por categoria de operação
const ttsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60, // ~4 audios/min POR ALUNO (chaveado por usuario, nao por IP)
  keyGenerator: chaveRate,
  message: { error: 'Limite de áudios atingido. Aguarde alguns minutos.' },
});

const relatorioLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20, // relatorio com IA e caro — 20/15min POR ALUNO
  keyGenerator: chaveRate,
  message: { error: 'Limite de relatórios atingido. Aguarde alguns minutos.' },
});

// Transcrição de áudio (Whisper) — fallback de Speaking p/ navegadores
// que bloqueiam a Web Speech API (in-app browsers, iOS fora do Safari).
const transcribeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 80, // ~5 gravacoes/min POR ALUNO
  keyGenerator: chaveRate,
  message: { error: 'Limite de gravações atingido. Aguarde alguns minutos.' },
});

const progressoLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200, // gravacoes de progresso — folga POR ALUNO
  keyGenerator: chaveRate,
  message: { error: 'Muitas gravações de progresso. Aguarde alguns minutos.' },
});

const otpLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  message: { error: 'Muitos envios de código. Aguarde 10 minutos.' },
});

// ── AUTH MIDDLEWARE ──────────────────────────────────
function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'Token não fornecido.' });
  const token = header.replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Token inválido ou expirado.' });
  }
}

function masterMiddleware(req, res, next) {
  const token = req.headers['x-master-token'] || req.headers['authorization']?.replace('Bearer ','');
  const masterToken = process.env.MASTER_TOKEN;
  console.log('[MASTER] token recebido:', token ? token.substring(0,8)+'...' : 'NENHUM');
  console.log('[MASTER] MASTER_TOKEN configurado:', masterToken ? 'SIM' : 'NÃO');
  if (!masterToken) {
    return res.status(500).json({ error: 'MASTER_TOKEN não configurado no servidor.' });
  }
  if (token !== masterToken) {
    return res.status(403).json({ error: 'Acesso negado. Token inválido.' });
  }
  next();
}

// ── HEALTH CHECK ─────────────────────────────────────
app.get('/', (req, res) => {
  res.json({ status: 'ok', app: 'Lenglish API', version: '2.0' });
});

// ═══════════════════════════════════════════════════════
// OTP — CONFIRMAÇÃO DE EMAIL
// ═══════════════════════════════════════════════════════

// Gera código OTP numérico de 6 dígitos
function gerarOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// POST /auth/enviar-codigo
// Gera e envia um OTP de 6 dígitos para o email informado
app.post('/auth/enviar-codigo', otpLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'E-mail inválido.' });
  }

  // Verificar se email já está cadastrado
  const existe = await pool.query('SELECT id FROM usuarios WHERE email = $1', [email]);
  if (existe.rows.length > 0) {
    return res.status(409).json({ error: 'Este e-mail já está cadastrado. Faça login.' });
  }

  const codigo = gerarOTP();
  const expira = new Date(Date.now() + 10 * 60 * 1000); // 10 minutos

  // Salvar OTP temporário na tabela otp_pendentes
  await pool.query(
    `INSERT INTO otp_pendentes (email, codigo, expira_em)
     VALUES ($1, $2, $3)
     ON CONFLICT (email) DO UPDATE SET codigo = $2, expira_em = $3, tentativas = 0`,
    [email, codigo, expira]
  );

  // Enviar email via Resend
  console.log(`[OTP] Enviando código para: ${email} | FROM: ${process.env.RESEND_FROM_EMAIL}`);
  try {
    const sendResult = await resend.emails.send({
      from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
      to: email,
      subject: `${codigo} — Código de confirmação Lenglish`,
      html: `
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8">
<style>
  body { font-family: 'Helvetica Neue', Arial, sans-serif; background: #F7F6F2; margin: 0; padding: 0; }
  .wrap { max-width: 480px; margin: 40px auto; background: #fff; border-radius: 16px; overflow: hidden; box-shadow: 0 4px 24px rgba(0,0,0,.08); }
  .hd { background: linear-gradient(135deg, #0F2D5E 0%, #1A3A6E 100%); padding: 32px; text-align: center; }
  .logo { font-size: 36px; font-weight: 900; color: #fff; letter-spacing: -1px; }
  .logo em { color: #C8942A; font-style: normal; }
  .body { padding: 32px; text-align: center; }
  .otp { font-size: 48px; font-weight: 900; letter-spacing: 12px; color: #0F2D5E; background: #F0F4FA; border-radius: 12px; padding: 18px 24px; display: inline-block; margin: 20px 0; font-family: monospace; }
  .note { font-size: 13px; color: #78766E; line-height: 1.65; margin-top: 12px; }
  .ft { background: #F7F6F2; padding: 18px; text-align: center; font-size: 11px; color: #B0AEA6; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hd"><div class="logo">Leng<em>lish</em></div></div>
  <div class="body">
    <p style="font-size:16px;font-weight:700;color:#0F2D5E;margin-bottom:4px">Confirme seu cadastro</p>
    <p style="font-size:14px;color:#78766E">Use este código para verificar seu e-mail:</p>
    <div class="otp">${codigo}</div>
    <div class="note">
      Este código é válido por <strong>10 minutos</strong>.<br>
      Se você não solicitou este cadastro, ignore este e-mail.
    </div>
  </div>
  <div class="ft">
    Centro Maranhense de Idiomas e Culturas · São Luís, MA<br>
    lenglish.com.br
  </div>
</div>
</body>
</html>`,
    });
    console.log('[OTP] Resend resultado:', JSON.stringify(sendResult));
    res.json({ ok: true, message: 'Código enviado.' });
  } catch (err) {
    console.error('[OTP] Erro Resend completo:', JSON.stringify(err), err.message);
    res.status(500).json({ error: 'Erro ao enviar e-mail. Verifique o endereço e tente novamente.' });
  }
});

// ═══════════════════════════════════════════════════════
// AUTH — CADASTRO E LOGIN
// ═══════════════════════════════════════════════════════

// POST /auth/registro — agora exige codigo_confirmacao (OTP)
app.post('/auth/registro', async (req, res) => {
  const { nome, sobrenome, email, senha, data_nascimento,
          instituicao, nivel, foto, whatsapp, cpf, codigo_confirmacao } = req.body;
  const cpfDigits = cpf ? String(cpf).replace(/\D/g, '') : null;

  if (!nome || !sobrenome || !senha || senha.length < 6) {
    return res.status(400).json({ error: 'Nome, sobrenome e senha (mín. 6 caracteres) são obrigatórios.' });
  }
  if (!email) {
    return res.status(400).json({ error: 'E-mail obrigatório.' });
  }
  if (!codigo_confirmacao || codigo_confirmacao.length !== 6) {
    return res.status(400).json({ error: 'Código de confirmação de 6 dígitos é obrigatório.' });
  }

  // Validar OTP
  const otpResult = await pool.query(
    `SELECT codigo, expira_em, tentativas FROM otp_pendentes WHERE email = $1`,
    [email]
  );

  if (otpResult.rows.length === 0) {
    return res.status(400).json({ error: 'Nenhum código encontrado para este e-mail. Solicite um novo.' });
  }

  const otp = otpResult.rows[0];
  if (new Date() > new Date(otp.expira_em)) {
    await pool.query('DELETE FROM otp_pendentes WHERE email = $1', [email]);
    return res.status(400).json({ error: 'Código expirado. Solicite um novo código.' });
  }
  if (otp.tentativas >= 5) {
    return res.status(400).json({ error: 'Muitas tentativas incorretas. Solicite um novo código.' });
  }
  if (otp.codigo !== codigo_confirmacao) {
    await pool.query(
      'UPDATE otp_pendentes SET tentativas = tentativas + 1 WHERE email = $1', [email]
    );
    return res.status(400).json({ error: 'Código incorreto. Verifique e tente novamente.' });
  }

  // OTP válido — limpar OTP e criar conta
  await pool.query('DELETE FROM otp_pendentes WHERE email = $1', [email]);

  // Validar idade mínima
  if (data_nascimento) {
    const idade = Math.floor((Date.now() - new Date(data_nascimento)) / (365.25 * 86400000));
    if (idade < 10) return res.status(400).json({ error: 'Idade mínima: 10 anos.' });
  }

  // Verificar email duplicado
  const existe = await pool.query('SELECT id FROM usuarios WHERE email = $1', [email]);
  if (existe.rows.length > 0) {
    return res.status(409).json({ error: 'E-mail já cadastrado.' });
  }

  try {
    const senhaHash = await bcrypt.hash(senha, 10);
    const codigo    = gerarCodigo();
    const fotoUrl   = foto || null;

    const result = await pool.query(
      `INSERT INTO usuarios
         (nome, sobrenome, email, senha_hash, data_nascimento, instituicao,
          nivel, codigo, foto_url, whatsapp, cpf, email_confirmado, data_inicio, turma)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,true,$12,$13)
       RETURNING id, nome, sobrenome, codigo, nivel`,
      [nome, sobrenome, email, senhaHash,
       data_nascimento || null,
       instituicao || 'Centro Maranhense de Idiomas e Culturas',
       nivel || 'basic', codigo, fotoUrl, whatsapp || null, cpfDigits,
       TURMA_INICIO, TURMA_ATUAL]
    );

    const usuario = result.rows[0];
    await inicializarProgresso(usuario.id);
    // Atualizar ultimo_acesso
    pool.query('UPDATE usuarios SET ultimo_acesso = NOW() WHERE id = $1', [usuario.id]).catch(()=>{});
    const token = jwt.sign({ id: usuario.id, codigo: usuario.codigo }, process.env.JWT_SECRET, { expiresIn: '90d' });

    // Email de boas-vindas
    resend.emails.send({
      from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
      to: email,
      subject: 'Bem-vindo à Lenglish! 🎓',
      html: `
<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px">
  <h1 style="color:#0F2D5E;font-size:28px;margin-bottom:4px">Leng<span style="color:#C8942A">lish</span></h1>
  <p style="color:#78766E;font-size:13px;margin-bottom:24px">Centro Maranhense de Idiomas e Culturas</p>
  <p style="font-size:15px;color:#1C1C1A">Olá, <strong>${nome}</strong>! Seu cadastro foi confirmado com sucesso.</p>
  <p style="font-size:14px;color:#78766E">Seu código de aluno:</p>
  <div style="font-size:22px;font-weight:900;letter-spacing:4px;color:#0F2D5E;background:#F0F4FA;border-radius:8px;padding:12px 20px;display:inline-block;font-family:monospace">${codigo}</div>
  <p style="font-size:13px;color:#78766E;margin-top:16px">Guarde este código — você precisará dele para acessar a plataforma.</p>
  <p style="font-size:13px;color:#78766E">Bons estudos! 🚀</p>
</div>`,
    }).catch(err => console.error('Erro email boas-vindas:', err));

    res.status(201).json({ token, usuario });
  } catch (err) {
    console.error('Erro no cadastro:', err);
    res.status(500).json({ error: 'Erro interno ao criar conta.' });
  }
});

// POST /auth/login
app.post('/auth/login', loginLimiter, async (req, res) => {
  const { codigo, senha } = req.body;
  if (!codigo || !senha) return res.status(400).json({ error: 'Código e senha são obrigatórios.' });

  try {
    const result = await pool.query(
      'SELECT * FROM usuarios WHERE codigo = $1',
      [codigo.toUpperCase()]
    );
    if (result.rows.length === 0) return res.status(401).json({ error: 'Código ou senha incorretos.' });

    const usuario = result.rows[0];
    const senhaOk = await bcrypt.compare(senha, usuario.senha_hash);
    if (!senhaOk) return res.status(401).json({ error: 'Código ou senha incorretos.' });

    // Verificar status de aprovação
    if (usuario.status_cadastro === 'pendente') {
      return res.status(403).json({
        error: 'Seu cadastro ainda está aguardando aprovação do professor. Você receberá um e-mail quando for aprovado.',
        status: 'pendente'
      });
    }
    if (usuario.status_cadastro === 'rejeitado') {
      return res.status(403).json({
        error: 'Seu cadastro foi recusado. Entre em contato com a instituição para mais informações.',
        status: 'rejeitado'
      });
    }

    // Atualizar ultimo_acesso
    pool.query('UPDATE usuarios SET ultimo_acesso = NOW() WHERE id = $1', [usuario.id]).catch(()=>{});
    const token = jwt.sign({ id: usuario.id, codigo: usuario.codigo }, process.env.JWT_SECRET, { expiresIn: '90d' });

    res.json({
      token,
      usuario: {
        id:           usuario.id,
        nome:         usuario.nome,
        sobrenome:    usuario.sobrenome,
        email:        usuario.email,
        codigo:       usuario.codigo,
        nivel:        usuario.nivel,
        modulo:       usuario.modulo,
        instituicao:  usuario.instituicao,
        foto_url:     usuario.foto_url,
        data_inicio:  usuario.data_inicio,
        turma:        usuario.turma,
      }
    });
  } catch (err) {
    console.error('Erro no login:', err);
    res.status(500).json({ error: 'Erro interno.' });
  }
});


// ═══════════════════════════════════════════════════════
// PERFIL
// ═══════════════════════════════════════════════════════

// GET /perfil
app.get('/perfil', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, nome, sobrenome, email, codigo, nivel, modulo, instituicao, foto_url, data_inicio, turma, cpf
       FROM usuarios WHERE id = $1`,
      [req.user.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Usuário não encontrado.' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Erro interno.' });
  }
});

// PATCH /perfil
app.patch('/perfil', authMiddleware, async (req, res) => {
  const { nome, sobrenome, foto_url, instituicao, cpf } = req.body;
  const cpfDigits = (cpf != null && String(cpf).trim() !== '') ? String(cpf).replace(/\D/g, '') : null;
  try {
    await pool.query(
      `UPDATE usuarios SET
         nome        = COALESCE($1, nome),
         sobrenome   = COALESCE($2, sobrenome),
         foto_url    = COALESCE($3, foto_url),
         instituicao = COALESCE($4, instituicao),
         cpf         = COALESCE($5, cpf)
       WHERE id = $6`,
      [nome, sobrenome, foto_url, instituicao, cpfDigits, req.user.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao atualizar perfil.' });
  }
});

// PATCH /perfil/senha
app.patch('/perfil/senha', authMiddleware, async (req, res) => {
  const { senha_atual, senha_nova } = req.body;
  if (!senha_atual || !senha_nova || senha_nova.length < 6) {
    return res.status(400).json({ error: 'Senha nova deve ter mínimo 6 caracteres.' });
  }
  try {
    const result = await pool.query('SELECT senha_hash FROM usuarios WHERE id = $1', [req.user.id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Usuário não encontrado.' });
    const ok = await bcrypt.compare(senha_atual, result.rows[0].senha_hash);
    if (!ok) return res.status(401).json({ error: 'Senha atual incorreta.' });
    const novaHash = await bcrypt.hash(senha_nova, 10);
    await pool.query('UPDATE usuarios SET senha_hash = $1 WHERE id = $2', [novaHash, req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao alterar senha.' });
  }
});

// ═══════════════════════════════════════════════════════
// PROGRESSO — SEMANAS E HABILIDADES
// ═══════════════════════════════════════════════════════

// GET /progresso — retorna todo o progresso do aluno
app.get('/progresso', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT semana, habilidade, concluido, concluido_em
       FROM progresso
       WHERE usuario_id = $1
       ORDER BY semana, habilidade`,
      [req.user.id]
    );

    // C3: rascunhos (respostas parciais + passo) para restauração multi-device
    const rascunhos = await pool.query(
      `SELECT semana, habilidade, passo, respostas
       FROM progresso_detalhe
       WHERE usuario_id = $1
       ORDER BY semana, habilidade`,
      [req.user.id]
    );

    // Buscar data de início do aluno
    const user = await pool.query('SELECT data_inicio, nivel FROM usuarios WHERE id = $1', [req.user.id]);
    const { data_inicio, nivel } = user.rows[0];

    res.json({
      data_inicio,
      nivel,
      progresso: result.rows,
      rascunhos: rascunhos.rows,
    });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao buscar progresso.' });
  }
});

// POST /progresso/concluir — marca uma habilidade como concluída
app.post('/progresso/concluir', progressoLimiter, authMiddleware, async (req, res) => {
  const { semana, habilidade } = req.body;
  const habilidades = ['listening', 'reading', 'speaking', 'writing'];

  if (semana < 0 || semana > 15 || !habilidades.includes(habilidade)) {
    return res.status(400).json({ error: 'Semana (0-15) ou habilidade inválida.' });
  }

  try {
    // Verificar se a semana está desbloqueada
    const desbloqueada = await semanaDesbloqueada(req.user.id, semana);
    if (!desbloqueada) {
      return res.status(403).json({ error: 'Semana bloqueada. Conclua a semana anterior primeiro.' });
    }

    // M4: UPSERT — se a linha não existir (estado inconsistente), cria
    await pool.query(
      `INSERT INTO progresso (usuario_id, semana, habilidade, concluido, concluido_em)
       VALUES ($1, $2, $3, true, NOW())
       ON CONFLICT (usuario_id, semana, habilidade)
       DO UPDATE SET concluido = true, concluido_em = NOW()`,
      [req.user.id, semana, habilidade]
    );

    // Verificar se a semana inteira foi concluída
    const semanaOk = await semanaConcluida(req.user.id, semana);

    res.json({ ok: true, semana_concluida: semanaOk });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao salvar progresso.' });
  }
});

// POST /progresso/passo — salva o passo atual dentro de uma habilidade
app.post('/progresso/passo', progressoLimiter, authMiddleware, async (req, res) => {
  const { semana, habilidade, passo, respostas } = req.body;
  try {
    await pool.query(
      `INSERT INTO progresso_detalhe (usuario_id, semana, habilidade, passo, respostas, atualizado_em)
       VALUES ($1,$2,$3,$4,$5,NOW())
       ON CONFLICT (usuario_id, semana, habilidade)
       DO UPDATE SET passo = $4, respostas = $5, atualizado_em = NOW()`,
      [req.user.id, semana, habilidade, passo, JSON.stringify(respostas || {})]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao salvar passo.' });
  }
});

// GET /progresso/passo/:semana/:habilidade — recupera passo salvo
app.get('/progresso/passo/:semana/:habilidade', authMiddleware, async (req, res) => {
  const { semana, habilidade } = req.params;
  try {
    const result = await pool.query(
      `SELECT passo, respostas FROM progresso_detalhe
       WHERE usuario_id = $1 AND semana = $2 AND habilidade = $3`,
      [req.user.id, parseInt(semana), habilidade]
    );
    if (result.rows.length === 0) return res.json({ passo: 0, respostas: {} });
    const row = result.rows[0];
    res.json({ passo: row.passo, respostas: row.respostas });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao buscar passo.' });
  }
});

// ═══════════════════════════════════════════════════════
// PAINEL MASTER
// ═══════════════════════════════════════════════════════

// ── AVALIAÇÃO DIAGNÓSTICA INICIAL (4 habilidades) ────────────────────
// POST /avaliacao — o aluno envia respostas + notas por habilidade (correção no frontend)
app.post('/avaliacao', authMiddleware, async (req, res) => {
  try {
    const { respostas, notas } = req.body || {};
    const n = notas || {};
    const clamp = v => Math.max(0, Math.min(100, Math.round(Number(v) || 0)));
    const nl = clamp(n.listening), nr = clamp(n.reading), ns = clamp(n.speaking), nw = clamp(n.writing);
    const ng = (n.geral !== undefined && n.geral !== null) ? clamp(n.geral) : Math.round((nl + nr + ns + nw) / 4);
    const result = await pool.query(
      `INSERT INTO avaliacao_inicial
         (usuario_id, respostas, nota_listening, nota_reading, nota_speaking, nota_writing, nota_geral, concluida_em)
       VALUES ($1,$2,$3,$4,$5,$6,$7,NOW())
       ON CONFLICT (usuario_id) DO UPDATE SET
         respostas      = EXCLUDED.respostas,
         nota_listening = EXCLUDED.nota_listening,
         nota_reading   = EXCLUDED.nota_reading,
         nota_speaking  = EXCLUDED.nota_speaking,
         nota_writing   = EXCLUDED.nota_writing,
         nota_geral     = EXCLUDED.nota_geral,
         concluida_em   = NOW()
       RETURNING *`,
      [req.user.id, JSON.stringify(respostas || {}), nl, nr, ns, nw, ng]
    );
    res.json({ ok: true, avaliacao: result.rows[0] });
  } catch (err) {
    console.error('Erro ao salvar avaliação:', err);
    res.status(500).json({ error: 'Erro ao salvar avaliação.' });
  }
});

// GET /avaliacao — o aluno consulta a própria avaliação (frontend decide se bloqueia a Week 1)
app.get('/avaliacao', authMiddleware, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM avaliacao_inicial WHERE usuario_id = $1', [req.user.id]);
    if (!r.rows.length) return res.json({ feita: false });
    res.json({ feita: true, avaliacao: r.rows[0] });
  } catch (err) {
    console.error('Erro ao consultar avaliação:', err);
    res.status(500).json({ error: 'Erro ao consultar avaliação.' });
  }
});

// GET /master/avaliacao/:usuarioId — o master consulta a avaliação de um aluno
app.get('/master/avaliacao/:usuarioId', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.*, u.nome, u.sobrenome, u.codigo, u.turma
         FROM avaliacao_inicial a JOIN usuarios u ON u.id = a.usuario_id
        WHERE a.usuario_id = $1`,
      [req.params.usuarioId]
    );
    if (!r.rows.length) return res.json({ feita: false });
    res.json({ feita: true, avaliacao: r.rows[0] });
  } catch (err) {
    console.error('Erro master avaliação:', err);
    res.status(500).json({ error: 'Erro ao consultar avaliação.' });
  }
});

// ── CERTIFICADO (emitido pelo proprio aluno apos concluir a Semana 16) ──────
// GET /certificado — elegibilidade e/ou o certificado ja emitido
app.get('/certificado', authMiddleware, async (req, res) => {
  try {
    const c = await pool.query('SELECT * FROM certificados WHERE usuario_id = $1', [req.user.id]);
    if (c.rows.length) {
      const ce = c.rows[0];
      return res.json({ emitido: true, elegivel: true, certificado: {
        codigo: ce.codigo, aluno_nome: ce.aluno_nome, curso: ce.curso, carga_horaria: ce.carga_horaria,
        notas: { listening: ce.nota_listening, reading: ce.nota_reading, speaking: ce.nota_speaking, writing: ce.nota_writing, geral: ce.nota_geral },
        emitido_em: ce.emitido_em
      }});
    }
    const elegivel = await certificadoElegivel(req.user.id);
    res.json({ emitido: false, elegivel });
  } catch (err) {
    console.error('[CERTIFICADO GET]', err);
    res.status(500).json({ error: 'Erro ao consultar certificado.' });
  }
});

// POST /certificado/emitir — aluno emite (so apos concluir todas as 16 semanas)
app.post('/certificado/emitir', authMiddleware, async (req, res) => {
  try {
    const ex = await pool.query('SELECT * FROM certificados WHERE usuario_id = $1', [req.user.id]);
    if (ex.rows.length) {
      const ce = ex.rows[0];
      // Recalcula as notas e atualiza (auto-corrige certificados emitidos antes de ajustes no cálculo)
      const notas = await notasPorHabilidadeCert(req.user.id);
      await pool.query(
        'UPDATE certificados SET nota_listening=$1, nota_reading=$2, nota_speaking=$3, nota_writing=$4, nota_geral=$5 WHERE usuario_id=$6',
        [notas.listening, notas.reading, notas.speaking, notas.writing, notas.geral, req.user.id]
      );
      return res.json({ ok: true, ja_emitido: true, certificado: {
        codigo: ce.codigo, aluno_nome: ce.aluno_nome, curso: ce.curso, carga_horaria: ce.carga_horaria,
        notas, emitido_em: ce.emitido_em
      }});
    }
    if (!(await certificadoElegivel(req.user.id))) {
      return res.status(403).json({ error: 'Certificado disponivel apenas apos a conclusao da Semana 16.' });
    }
    const u = await pool.query('SELECT nome, sobrenome FROM usuarios WHERE id = $1', [req.user.id]);
    if (!u.rows.length) return res.status(404).json({ error: 'Aluno nao encontrado.' });
    const nomeCompleto = (u.rows[0].nome + ' ' + (u.rows[0].sobrenome || '')).trim();
    const notas = await notasPorHabilidadeCert(req.user.id);
    let codigo = gerarCodigo();
    for (let t = 0; t < 5; t++) {
      const dup = await pool.query('SELECT 1 FROM certificados WHERE codigo = $1', [codigo]);
      if (!dup.rows.length) break;
      codigo = gerarCodigo();
    }
    const ins = await pool.query(
      `INSERT INTO certificados
         (codigo, usuario_id, aluno_nome, nota_listening, nota_reading, nota_speaking, nota_writing, nota_geral)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING codigo, curso, carga_horaria, emitido_em`,
      [codigo, req.user.id, nomeCompleto, notas.listening, notas.reading, notas.speaking, notas.writing, notas.geral]
    );
    const row = ins.rows[0];
    console.log('[CERTIFICADO] Emitido ' + codigo + ' para ' + nomeCompleto);
    res.json({ ok: true, certificado: {
      codigo: row.codigo, aluno_nome: nomeCompleto, curso: row.curso, carga_horaria: row.carga_horaria,
      notas, emitido_em: row.emitido_em
    }});
  } catch (err) {
    console.error('[CERTIFICADO EMITIR]', err);
    res.status(500).json({ error: 'Erro ao emitir certificado.' });
  }
});

// ── INTERCÂMBIO TORONTO 2027 — inscrições e pagamentos (master) ──────────────
function _numBR(v){ const n = Number(String(v==null?'':v).replace(/\./g,'').replace(',','.')); return isNaN(n)?NaN:n; }
function _num(v){ // aceita "5200", "5200.00", "5.200,00" e "5200,00"
  if (v==null || v==='') return 0;
  var str = String(v).trim();
  if (/,\d{1,2}$/.test(str)) str = str.replace(/\./g,'').replace(',','.'); // formato BR
  var n = Number(str); return isNaN(n) ? 0 : n;
}

// POST /master/intercambio — criar inscrição
app.post('/master/intercambio', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.aluno_nome || !String(b.aluno_nome).trim()) return res.status(400).json({ error: 'Nome do aluno é obrigatório.' });
    const vglobal   = (b.valor_global != null && b.valor_global !== '') ? _num(b.valor_global) : 5200;
    const vdesconto = _num(b.valor_desconto);
    const vfinal    = Math.max(0, +(vglobal - vdesconto).toFixed(2));
    const vpago     = Math.max(0, _num(b.valor_pago));
    const vcotacao  = (b.cotacao != null && b.cotacao !== '') ? _num(b.cotacao) : 5.29;
    let codigo = gerarCodigo();
    for (let t=0;t<5;t++){ const d=await pool.query('SELECT 1 FROM intercambio_inscricoes WHERE codigo=$1',[codigo]); if(!d.rows.length)break; codigo=gerarCodigo(); }
    const r = await pool.query(
      `INSERT INTO intercambio_inscricoes
        (codigo, aluno_nome, aluno_cpf, aluno_nascimento, aluno_email, aluno_fone,
         responsavel_nome, responsavel_cpf, responsavel2_nome, responsavel2_cpf, cep, endereco, moeda,
         nome_programa, prog_inicio, prog_encerramento, carga_semanal, instituicao, curso, nacionalidade, formacao, passaporte,
         valor_global, valor_desconto, valor_final, valor_pago, cotacao, ano)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'USD',$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27) RETURNING *`,
      [codigo, String(b.aluno_nome).trim(), b.aluno_cpf||null, b.aluno_nascimento||null, b.aluno_email||null, b.aluno_fone||null,
       b.responsavel_nome||null, b.responsavel_cpf||null, b.responsavel2_nome||null, b.responsavel2_cpf||null, b.cep||null, b.endereco||null,
       b.nome_programa||'Lenglish Program', b.prog_inicio||null, b.prog_encerramento||null, b.carga_semanal||'17h',
       b.instituicao||'Northern Secondary School', b.curso||'Intensive Course of English', b.nacionalidade||null, b.formacao||null, b.passaporte||null,
       vglobal, vdesconto, vfinal, vpago, vcotacao, b.ano||null]);
    res.json({ ok:true, inscricao: r.rows[0] });
  } catch (err) { console.error('[INTERCAMBIO POST]', err); res.status(500).json({ error:'Erro ao criar inscrição.' }); }
});

// PUT /master/intercambio/:id — editar dados do intercambista (preserva código e valor_pago)
app.put('/master/intercambio/:id', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.aluno_nome || !String(b.aluno_nome).trim()) return res.status(400).json({ error: 'Nome do aluno é obrigatório.' });
    const vglobal   = (b.valor_global != null && b.valor_global !== '') ? _num(b.valor_global) : 5200;
    const vdesconto = _num(b.valor_desconto);
    const vfinal    = Math.max(0, +(vglobal - vdesconto).toFixed(2));
    const vcotacao  = (b.cotacao != null && b.cotacao !== '') ? _num(b.cotacao) : 5.29;
    const vpago     = (b.valor_pago != null && b.valor_pago !== '') ? Math.max(0, _num(b.valor_pago)) : null;
    const r = await pool.query(
      `UPDATE intercambio_inscricoes SET
         aluno_nome=$1, aluno_cpf=$2, aluno_nascimento=$3, aluno_email=$4, aluno_fone=$5,
         responsavel_nome=$6, responsavel_cpf=$7, responsavel2_nome=$8, responsavel2_cpf=$9,
         cep=$10, endereco=$11, nome_programa=$12, prog_inicio=$13, prog_encerramento=$14,
         carga_semanal=$15, instituicao=$16, curso=$17, nacionalidade=$18, formacao=$19, passaporte=$20,
         valor_global=$21, valor_desconto=$22, valor_final=$23, cotacao=$24,
         valor_pago=COALESCE($25, valor_pago), ano=$26, atualizado_em=NOW()
       WHERE id=$27 RETURNING *`,
      [String(b.aluno_nome).trim(), b.aluno_cpf||null, b.aluno_nascimento||null, b.aluno_email||null, b.aluno_fone||null,
       b.responsavel_nome||null, b.responsavel_cpf||null, b.responsavel2_nome||null, b.responsavel2_cpf||null,
       b.cep||null, b.endereco||null, b.nome_programa||null, b.prog_inicio||null, b.prog_encerramento||null,
       b.carga_semanal||null, b.instituicao||null, b.curso||null, b.nacionalidade||null, b.formacao||null, b.passaporte||null,
       vglobal, vdesconto, vfinal, vcotacao, vpago, b.ano||null, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Credenciamento não encontrado.' });
    res.json({ ok:true, inscricao: r.rows[0] });
  } catch (err) { console.error('[INTERCAMBIO PUT]', err); res.status(500).json({ error:'Erro ao atualizar inscrição.' }); }
});

// GET /master/intercambio — listar inscrições
app.get('/master/intercambio', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM intercambio_inscricoes ORDER BY criado_em DESC');
    res.json({ inscricoes: r.rows });
  } catch (err) { console.error('[INTERCAMBIO GET]', err); res.status(500).json({ error:'Erro ao listar inscrições.' }); }
});

// POST /master/intercambio/:id/pagamento — registrar pagamento parcial
app.post('/master/intercambio/:id/pagamento', masterMiddleware, async (req, res) => {
  try {
    const valor = _num((req.body||{}).valor);
    if (!valor || valor <= 0) return res.status(400).json({ error:'Valor de pagamento inválido.' });
    const r = await pool.query(
      'UPDATE intercambio_inscricoes SET valor_pago = valor_pago + $1, atualizado_em = NOW() WHERE id = $2 RETURNING *',
      [valor, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error:'Inscrição não encontrada.' });
    res.json({ ok:true, inscricao: r.rows[0] });
  } catch (err) { console.error('[INTERCAMBIO PGTO]', err); res.status(500).json({ error:'Erro ao registrar pagamento.' }); }
});

// DELETE /master/intercambio/:id — remover credenciamento (ex.: duplicatas)
app.delete('/master/intercambio/:id', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM intercambio_inscricoes WHERE id = $1 RETURNING id', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Credenciamento não encontrado.' });
    res.json({ ok: true });
  } catch (err) { console.error('[INTERCAMBIO DELETE]', err); res.status(500).json({ error: 'Erro ao excluir.' }); }
});

// ── DETALHAMENTO FINANCEIRO — despesas detalhadas do intercâmbio (por inscrição) ──
// POST /master/intercambio/:id/detalhamento — salvar/atualizar detalhamento
app.post('/master/intercambio/:id/detalhamento', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    const cot = (b.cotacao != null && b.cotacao !== '') ? _num(b.cotacao) : 5.50;
    const itens = Array.isArray(b.itens) ? b.itens : [];
    let totUsd = 0, totBrl = 0;
    const limpos = itens.map(function (it) {
      let moeda = it.moeda; if (['USD','BRL','TBD','CEMIC'].indexOf(moeda) < 0) moeda = 'USD';
      const val = Math.max(0, _num(it.valor));
      let usd = 0, brl = 0;
      if (moeda === 'USD' || moeda === 'BRL') {
        usd = moeda === 'USD' ? val : (cot ? +(val / cot).toFixed(2) : 0);
        brl = moeda === 'BRL' ? val : +(val * cot).toFixed(2);
        totUsd += usd; totBrl += brl;
      }
      return { label: String(it.label || '').slice(0, 120), moeda: moeda, valor: val, usd: usd, brl: brl };
    });
    totUsd = +totUsd.toFixed(2); totBrl = +totBrl.toFixed(2);
    const descVal = Math.max(0, _num(b.desconto));
    const descMoeda = (b.desconto_moeda === 'BRL') ? 'BRL' : 'USD';
    const entVal = Math.max(0, _num(b.entrada));
    const entMoeda = (b.entrada_moeda === 'BRL') ? 'BRL' : 'USD';
    const r = await pool.query(
      `UPDATE intercambio_inscricoes
         SET df_periodo = $1, df_escola = $2, df_cotacao = $3, df_itens = $4,
             df_total_usd = $5, df_total_brl = $6,
             df_desconto = $8, df_desconto_moeda = $9, df_entrada = $10, df_entrada_moeda = $11,
             df_emitido = COALESCE(df_emitido, NOW()), atualizado_em = NOW()
       WHERE id = $7 RETURNING id, codigo, df_emitido`,
      [b.periodo || null, b.escola || null, cot, JSON.stringify(limpos), totUsd, totBrl, req.params.id,
       descVal, descMoeda, entVal, entMoeda]);
    if (!r.rows.length) return res.status(404).json({ error: 'Inscrição não encontrada.' });
    res.json({ ok: true, codigo: r.rows[0].codigo, total_usd: totUsd, total_brl: totBrl, emitido_em: r.rows[0].df_emitido });
  } catch (err) { console.error('[DETALHAMENTO POST]', err); res.status(500).json({ error: 'Erro ao salvar detalhamento.' }); }
});

// GET /master/intercambio/:id/detalhamento — carregar detalhamento salvo
app.get('/master/intercambio/:id/detalhamento', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT codigo, aluno_nome, prog_inicio, prog_encerramento, instituicao, cotacao,
              df_periodo, df_escola, df_cotacao, df_itens, df_total_usd, df_total_brl, df_emitido,
              df_desconto, df_desconto_moeda, df_entrada, df_entrada_moeda
       FROM intercambio_inscricoes WHERE id = $1`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Inscrição não encontrada.' });
    res.json({ ok: true, detalhamento: r.rows[0] });
  } catch (err) { console.error('[DETALHAMENTO GET]', err); res.status(500).json({ error: 'Erro ao carregar detalhamento.' }); }
});

// ── CADASTRO DE VALORES — vincula até 2 alunos e aplica desconto sobre o total ──
// POST /master/valores — criar
app.post('/master/valores', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.a1_nome || !String(b.a1_nome).trim()) return res.status(400).json({ error: 'Informe ao menos o primeiro aluno.' });
    const a1v = Math.max(0, _num(b.a1_valor));
    const a2v = Math.max(0, _num(b.a2_valor));
    const desc = Math.max(0, _num(b.desconto));
    const subtotal = +(a1v + a2v).toFixed(2);
    const total = Math.max(0, +(subtotal - desc).toFixed(2));
    const moeda = (b.moeda === 'USD') ? 'USD' : 'BRL';
    const cot = (b.cotacao != null && b.cotacao !== '') ? _num(b.cotacao) : 5.29;
    let codigo = gerarCodigo();
    for (let t=0;t<5;t++){ const d=await pool.query('SELECT 1 FROM valores_cadastros WHERE codigo=$1',[codigo]); if(!d.rows.length)break; codigo=gerarCodigo(); }
    const pagEnt = Math.max(0, _num(b.pag_entrada));
    const pagParc = Math.max(0, parseInt(b.pag_parcelas, 10) || 0);
    const r = await pool.query(
      `INSERT INTO valores_cadastros
        (codigo, titulo, a1_nome, a1_cpf, a1_valor, a2_nome, a2_cpf, a2_valor, desconto, valor_total, moeda, cotacao, observacao, observacao_en, pag_entrada, pag_parcelas, pag_venc, pag_obs)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) RETURNING *`,
      [codigo, b.titulo || null, String(b.a1_nome).trim(), b.a1_cpf || null, a1v,
       (b.a2_nome && String(b.a2_nome).trim()) ? String(b.a2_nome).trim() : null, b.a2_cpf || null, a2v,
       desc, total, moeda, cot, b.observacao || null, b.observacao_en || null,
       pagEnt, pagParc, b.pag_venc || null, b.pag_obs || null]);
    res.json({ ok: true, cadastro: r.rows[0] });
  } catch (err) { console.error('[VALORES POST]', err); res.status(500).json({ error: 'Erro ao salvar cadastro de valores.' }); }
});

// PUT /master/valores/:id — editar cadastro existente (preserva o código)
app.put('/master/valores/:id', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.a1_nome || !String(b.a1_nome).trim()) return res.status(400).json({ error: 'Informe ao menos o primeiro aluno.' });
    const a1v = Math.max(0, _num(b.a1_valor));
    const a2v = Math.max(0, _num(b.a2_valor));
    const desc = Math.max(0, _num(b.desconto));
    const subtotal = +(a1v + a2v).toFixed(2);
    const total = Math.max(0, +(subtotal - desc).toFixed(2));
    const moeda = (b.moeda === 'USD') ? 'USD' : 'BRL';
    const cot = (b.cotacao != null && b.cotacao !== '') ? _num(b.cotacao) : 5.29;
    const pagEnt = Math.max(0, _num(b.pag_entrada));
    const pagParc = Math.max(0, parseInt(b.pag_parcelas, 10) || 0);
    const r = await pool.query(
      `UPDATE valores_cadastros SET
         titulo=$1, a1_nome=$2, a1_cpf=$3, a1_valor=$4, a2_nome=$5, a2_cpf=$6, a2_valor=$7,
         desconto=$8, valor_total=$9, moeda=$10, cotacao=$11, observacao=$12, observacao_en=$13,
         pag_entrada=$14, pag_parcelas=$15, pag_venc=$16, pag_obs=$17
       WHERE id=$18 RETURNING *`,
      [b.titulo || null, String(b.a1_nome).trim(), b.a1_cpf || null, a1v,
       (b.a2_nome && String(b.a2_nome).trim()) ? String(b.a2_nome).trim() : null, b.a2_cpf || null, a2v,
       desc, total, moeda, cot, b.observacao || null, b.observacao_en || null,
       pagEnt, pagParc, b.pag_venc || null, b.pag_obs || null, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Cadastro não encontrado.' });
    res.json({ ok: true, cadastro: r.rows[0] });
  } catch (err) { console.error('[VALORES PUT]', err); res.status(500).json({ error: 'Erro ao atualizar cadastro de valores.' }); }
});

// GET /master/valores — listar
app.get('/master/valores', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM valores_cadastros ORDER BY criado_em DESC');
    res.json({ cadastros: r.rows });
  } catch (err) { console.error('[VALORES GET]', err); res.status(500).json({ error: 'Erro ao listar cadastros de valores.' }); }
});

// DELETE /master/valores/:id — remover
app.delete('/master/valores/:id', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM valores_cadastros WHERE id = $1 RETURNING id', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Cadastro não encontrado.' });
    res.json({ ok: true });
  } catch (err) { console.error('[VALORES DELETE]', err); res.status(500).json({ error: 'Erro ao excluir.' }); }
});

// ── ENTREVISTA DE INTERCÂMBIO (áudio) ──────────────────────────────────────
// Elegível: o CPF do usuário consta em um credenciamento de intercâmbio.
async function _entrevistaElegivel(userId) {
  const u = await pool.query('SELECT cpf FROM usuarios WHERE id = $1', [userId]);
  const cpf = (u.rows.length && u.rows[0].cpf) ? String(u.rows[0].cpf).replace(/\D/g, '') : '';
  if (!cpf) return { elegivel: false, cpf: null, nome: null };
  const ic = await pool.query(
    "SELECT aluno_nome FROM intercambio_inscricoes WHERE regexp_replace(coalesce(aluno_cpf,''),'[^0-9]','','g') = $1 LIMIT 1",
    [cpf]);
  return { elegivel: ic.rows.length > 0, cpf, nome: ic.rows.length ? ic.rows[0].aluno_nome : null };
}

// GET /entrevista/status — elegibilidade + respostas já gravadas
app.get('/entrevista/status', authMiddleware, async (req, res) => {
  try {
    const el = await _entrevistaElegivel(req.user.id);
    let respostas = [];
    if (el.elegivel) {
      const r = await pool.query(
        'SELECT pergunta_idx, pergunta, resposta, atualizado_em FROM entrevista_intercambio WHERE usuario_id = $1 ORDER BY pergunta_idx',
        [req.user.id]);
      respostas = r.rows;
    }
    res.json({ elegivel: el.elegivel, nome: el.nome, respostas });
  } catch (err) { console.error('[ENTREVISTA STATUS]', err); res.status(500).json({ error: 'Erro ao carregar entrevista.' }); }
});

// POST /entrevista/resposta — grava/atualiza a resposta de uma pergunta
app.post('/entrevista/resposta', authMiddleware, async (req, res) => {
  try {
    const el = await _entrevistaElegivel(req.user.id);
    if (!el.elegivel) return res.status(403).json({ error: 'Entrevista disponível apenas para inscritos no intercâmbio.' });
    const idx = parseInt((req.body || {}).pergunta_idx, 10);
    if (isNaN(idx)) return res.status(400).json({ error: 'Pergunta inválida.' });
    const pergunta = String((req.body || {}).pergunta || '').substring(0, 400);
    const resposta = String((req.body || {}).resposta || '').substring(0, 4000);
    await pool.query(
      `INSERT INTO entrevista_intercambio (usuario_id, pergunta_idx, pergunta, resposta, atualizado_em)
       VALUES ($1,$2,$3,$4,NOW())
       ON CONFLICT (usuario_id, pergunta_idx)
       DO UPDATE SET resposta = EXCLUDED.resposta, pergunta = EXCLUDED.pergunta, atualizado_em = NOW()`,
      [req.user.id, idx, pergunta, resposta]);
    res.json({ ok: true });
  } catch (err) { console.error('[ENTREVISTA POST]', err); res.status(500).json({ error: 'Erro ao salvar resposta.' }); }
});

// GET /master/entrevista/:id — relatório da entrevista (por inscrição de intercâmbio)
app.get('/master/entrevista/:id', masterMiddleware, async (req, res) => {
  try {
    const ic = await pool.query('SELECT aluno_nome, aluno_cpf FROM intercambio_inscricoes WHERE id = $1', [req.params.id]);
    if (!ic.rows.length) return res.status(404).json({ error: 'Inscrição não encontrada.' });
    const cpf = ic.rows[0].aluno_cpf ? String(ic.rows[0].aluno_cpf).replace(/\D/g, '') : '';
    let respostas = [], vinculado = false;
    if (cpf) {
      const u = await pool.query(
        "SELECT id FROM usuarios WHERE regexp_replace(coalesce(cpf,''),'[^0-9]','','g') = $1 LIMIT 1", [cpf]);
      if (u.rows.length) {
        vinculado = true;
        const r = await pool.query(
          'SELECT pergunta_idx, pergunta, resposta, atualizado_em FROM entrevista_intercambio WHERE usuario_id = $1 ORDER BY pergunta_idx',
          [u.rows[0].id]);
        respostas = r.rows;
      }
    }
    res.json({ aluno_nome: ic.rows[0].aluno_nome, cpf: ic.rows[0].aluno_cpf || null, vinculado, respostas });
  } catch (err) { console.error('[MASTER ENTREVISTA]', err); res.status(500).json({ error: 'Erro ao carregar entrevista.' }); }
});

// GET /master/alunos
app.get('/master/alunos', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         u.id, u.nome, u.sobrenome, u.email, u.codigo, u.nivel, u.modulo,
         u.instituicao, u.data_inicio,
         COUNT(p.id) FILTER (WHERE p.concluido = true) AS habilidades_concluidas,
         (SELECT COUNT(*) FROM progresso WHERE usuario_id = u.id) AS total_habilidades
       FROM usuarios u
       LEFT JOIN progresso p ON p.usuario_id = u.id
       GROUP BY u.id
       ORDER BY u.data_inicio DESC`
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Erro ao listar alunos.' });
  }
});

// GET /master/aluno/:id
// PATCH /master/aluno/:id/nivel — define nível e módulo do aluno (config manual)
app.patch('/master/aluno/:id/nivel', masterMiddleware, async (req, res) => {
  const { nivel, modulo } = req.body;
  const NIVEIS  = ['basic', 'pre', 'inter', 'adv'];
  const MODULOS = ['basico-1','basico-2','pre-1','pre-2','inter-1','inter-2','adv-1','adv-2'];

  if (nivel && !NIVEIS.includes(nivel)) {
    return res.status(400).json({ error: 'Nível inválido.' });
  }
  if (modulo && !MODULOS.includes(modulo)) {
    return res.status(400).json({ error: 'Módulo inválido.' });
  }
  if (!nivel && !modulo) {
    return res.status(400).json({ error: 'Informe nível e/ou módulo.' });
  }

  try {
    // Atualização dinâmica só dos campos enviados
    const sets = [];
    const vals = [];
    let i = 1;
    if (nivel)  { sets.push('nivel = $'  + i++); vals.push(nivel); }
    if (modulo) { sets.push('modulo = $' + i++); vals.push(modulo); }
    vals.push(req.params.id);

    const r = await pool.query(
      'UPDATE usuarios SET ' + sets.join(', ') + ' WHERE id = $' + i + ' RETURNING id, nome, nivel, modulo',
      vals
    );
    if (!r.rows.length) return res.status(404).json({ error: 'Aluno não encontrado.' });

    console.log('[NIVEL] Aluno #' + req.params.id + ' → nível=' + (nivel||'—') + ' módulo=' + (modulo||'—'));
    res.json({ ok: true, aluno: r.rows[0] });
  } catch (err) {
    console.error('[NIVEL]', err);
    res.status(500).json({ error: 'Erro ao atualizar nível/módulo.' });
  }
});

app.get('/master/aluno/:id', masterMiddleware, async (req, res) => {
  try {
    const usuario = await pool.query(
      'SELECT id, nome, sobrenome, email, codigo, nivel, modulo, instituicao, data_inicio, foto_url FROM usuarios WHERE id = $1',
      [req.params.id]
    );
    if (usuario.rows.length === 0) return res.status(404).json({ error: 'Aluno não encontrado.' });

    const progresso = await pool.query(
      `SELECT semana, habilidade, concluido, concluido_em
       FROM progresso WHERE usuario_id = $1 ORDER BY semana, habilidade`,
      [req.params.id]
    );

    // Estatísticas agregadas por semana
    const semanas = {};
    progresso.rows.forEach(p => {
      if (!semanas[p.semana]) semanas[p.semana] = { concluidas: 0, total: 0, habilidades: {} };
      semanas[p.semana].total++;
      semanas[p.semana].habilidades[p.habilidade] = {
        concluido: p.concluido,
        concluido_em: p.concluido_em
      };
      if (p.concluido) semanas[p.semana].concluidas++;
    });

    const total_concluidas = progresso.rows.filter(p => p.concluido).length;
    const semanas_completas = Object.values(semanas).filter(s => s.concluidas === 4).length;

    res.json({
      usuario: usuario.rows[0],
      progresso: progresso.rows,
      stats: {
        total_habilidades: progresso.rows.length,
        total_concluidas,
        semanas_completas,
        percentual: Math.round(semanas_completas / TOTAL_SEMANAS_PROGRAMA * 100)
      },
      semanas
    });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao buscar aluno.' });
  }
});

// GET /master/stats
app.get('/master/stats', masterMiddleware, async (req, res) => {
  try {
    const [total, porNivel, concluidos] = await Promise.all([
      pool.query('SELECT COUNT(*) FROM usuarios'),
      pool.query('SELECT nivel, COUNT(*) FROM usuarios GROUP BY nivel'),
      pool.query(`SELECT COUNT(DISTINCT usuario_id) FROM progresso
                  WHERE semana = 15 AND habilidade = 'writing' AND concluido = true`),
    ]);
    res.json({
      total_alunos:    parseInt(total.rows[0].count),
      por_nivel:       porNivel.rows,
      cursos_concluidos: parseInt(concluidos.rows[0].count),
    });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao buscar estatísticas.' });
  }
});

// ═══════════════════════════════════════════════════════
// HELPERS
// ═══════════════════════════════════════════════════════

function gerarCodigo() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'LG-';
  for (let i = 0; i < 8; i++) {
    if (i === 4) code += '-';
    code += chars[Math.floor(Math.random() * chars.length)];
  }
  return code; // ex: LG-ABCD-EFGH
}

// Notas por habilidade p/ certificado: media das 16 semanas (% de acerto de cada semana)
async function notasPorHabilidadeCert(usuarioId) {
  const SK = ['listening','reading','speaking','writing'];
  const det = await pool.query('SELECT semana, habilidade, respostas FROM progresso_detalhe WHERE usuario_id = $1', [usuarioId]);
  const prog = await pool.query('SELECT semana, habilidade, concluido FROM progresso WHERE usuario_id = $1', [usuarioId]);
  const feito = {}; ['listening','reading','speaking','writing'].forEach(sk => { feito[sk] = {}; });
  prog.rows.forEach(r => { if (feito[r.habilidade]) feito[r.habilidade][parseInt(r.semana)] = (r.concluido === true); });
  const acertou = (entry) => {
    if (entry && typeof entry === 'object' && 'correct' in entry) return entry.correct === true;
    return entry === true || entry === 'correct';
  };
  const acc = {}; SK.forEach(sk => { acc[sk] = {}; });
  det.rows.forEach(row => {
    const sk = row.habilidade; if (!SK.includes(sk)) return;
    let respostas = {};
    try { respostas = typeof row.respostas === 'string' ? JSON.parse(row.respostas) : (row.respostas || {}); } catch(_) { respostas = {}; }
    let a = 0, t = 0;
    Object.keys(respostas).forEach(key => {
      if (!['mc_','tf_','grammar_','vocab_'].some(p => key.startsWith(p))) return;
      const bloco = respostas[key];
      if (!bloco || typeof bloco !== 'object') return;
      Object.keys(bloco).forEach(qi => { t++; if (acertou(bloco[qi])) a++; });
    });
    const sem = parseInt(row.semana);
    if (!acc[sk][sem]) acc[sk][sem] = { a:0, t:0 };
    acc[sk][sem].a += a; acc[sk][sem].t += t;
  });
  const notas = {};
  SK.forEach(sk => {
    let soma = 0;
    for (let sem = 0; sem < 16; sem++) {
      const w = acc[sk][sem];
      // Habilidades de produção (ex.: Speaking) não têm questões corrigíveis:
      // se a semana foi concluída, conta como 100% (conclusão); senão, 0%.
      if (w && w.t > 0) soma += (w.a / w.t * 100);
      else if (feito[sk] && feito[sk][sem]) soma += 100;
    }
    notas[sk] = Math.round(soma / 16);
  });
  notas.geral = Math.round((notas.listening + notas.reading + notas.speaking + notas.writing) / 4);
  return notas;
}

// Elegivel ao certificado: concluiu todas as 16 semanas (16 x 4 = 64 habilidades)
async function certificadoElegivel(usuarioId) {
  const r = await pool.query('SELECT COUNT(*)::int AS n FROM progresso WHERE usuario_id = $1 AND concluido = true', [usuarioId]);
  return r.rows[0].n >= 64;
}

async function inicializarProgresso(usuarioId) {
  const habilidades = ['listening', 'reading', 'speaking', 'writing'];
  const valores = [];
  const params = [];
  let idx = 1;
  for (let s = 0; s < 16; s++) {
    for (const h of habilidades) {
      valores.push(`($${idx++}, $${idx++}, $${idx++})`);
      params.push(usuarioId, s, h);
    }
  }
  await pool.query(
    `INSERT INTO progresso (usuario_id, semana, habilidade) VALUES ${valores.join(',')}
     ON CONFLICT DO NOTHING`,
    params
  );
}

async function semanaConcluida(usuarioId, semana) {
  const result = await pool.query(
    `SELECT COUNT(*) FROM progresso
     WHERE usuario_id = $1 AND semana = $2 AND concluido = true`,
    [usuarioId, semana]
  );
  return parseInt(result.rows[0].count) === 4;
}

async function semanaDesbloqueada(usuarioId, semana) {
  if (semana === 0) return true;

  // C4: Desbloqueio APENAS por data.
  // A verificação de "semana anterior concluída" foi removida do backend:
  // quando o sync do frontend falha temporariamente, o banco fica atrasado
  // em relação ao progresso real do aluno, e essa checagem o travava
  // permanentemente (403 em /progresso/concluir). A regra de progressão
  // pedagógica é aplicada no frontend, que conhece o estado local completo.
  const user = await pool.query('SELECT data_inicio FROM usuarios WHERE id = $1', [usuarioId]);
  if (!user.rows.length) return false;
  const inicio = new Date(user.rows[0].data_inicio);
  const dataLiberacao = new Date(inicio.getTime() + semana * 7 * 24 * 3600 * 1000);
  return new Date() >= dataLiberacao;
}

// ══ AULAS AO VIVO — 2ª etapa (calendário por turma; link liberado no horário) ══
const AULA_TOLERANCIA_MIN = 10; // minutos de tolerância para liberar o link antes do início

// Elegibilidade: o aluno concluiu 100% das aulas semanais (todas as habilidades).
async function alunoConcluiuTudo(usuarioId){
  const r = await pool.query(
    `SELECT COUNT(*) FILTER (WHERE concluido = true) AS c FROM progresso WHERE usuario_id = $1`,
    [usuarioId]
  );
  return (parseInt(r.rows[0].c) || 0) >= TOTAL_SEMANAS_PROGRAMA * 4;
}
function _turmaNorm(t){ var n=Number(t); return (n>=2)?n:1; }
function _aulaStatus(a, now){
  const ini = new Date(a.inicio), fim = new Date(a.fim);
  const abreEm = new Date(ini.getTime() - AULA_TOLERANCIA_MIN * 60 * 1000);
  if (now < abreEm) return 'futura';
  if (now <= fim)   return a.aberta ? 'ao_vivo' : 'fechada';
  return 'encerrada';
}

// GET /turma/aulas — lista do aluno (SEM link; status calculado no servidor)
app.get('/turma/aulas', authMiddleware, async (req, res) => {
  try {
    const u = await pool.query('SELECT turma FROM usuarios WHERE id = $1', [req.user.id]);
    if (!u.rows.length) return res.status(404).json({ error: 'Aluno não encontrado.' });
    const turma = _turmaNorm(u.rows[0].turma);
    const elegivel = await alunoConcluiuTudo(req.user.id);
    const now = new Date();
    const aulas = await pool.query(
      `SELECT id, numero, titulo, descricao, inicio, fim, gravacao_url, aberta
       FROM aulas_ao_vivo WHERE turma = $1 ORDER BY numero`, [turma]);
    const lista = aulas.rows.map(a => {
      const status = _aulaStatus(a, now);
      return {
        id: a.id, numero: a.numero, titulo: a.titulo, descricao: a.descricao,
        inicio: a.inicio, fim: a.fim, status,
        tem_link: !!a.link,
        gravacao_url: (status === 'encerrada') ? (a.gravacao_url || null) : null
      };
    });
    res.json({ elegivel, turma, servidor_agora: now.toISOString(), tolerancia_min: AULA_TOLERANCIA_MIN, aulas: lista });
  } catch (err) {
    console.error('[TURMA AULAS]', err);
    res.status(500).json({ error: 'Erro ao buscar aulas.' });
  }
});

// POST /turma/aula/:id/entrar — devolve o link SÓ se elegível e dentro da janela
app.post('/turma/aula/:id/entrar', authMiddleware, async (req, res) => {
  try {
    const u = await pool.query('SELECT turma FROM usuarios WHERE id = $1', [req.user.id]);
    if (!u.rows.length) return res.status(404).json({ error: 'Aluno não encontrado.' });
    const turma = _turmaNorm(u.rows[0].turma);
    if (!(await alunoConcluiuTudo(req.user.id)))
      return res.status(403).json({ error: 'Conclua 100% das aulas semanais para acessar as aulas ao vivo.' });
    const r = await pool.query('SELECT * FROM aulas_ao_vivo WHERE id = $1 AND turma = $2', [req.params.id, turma]);
    if (!r.rows.length) return res.status(404).json({ error: 'Aula não encontrada.' });
    const a = r.rows[0];
    const now = new Date(), ini = new Date(a.inicio), fim = new Date(a.fim);
    const abreEm = new Date(ini.getTime() - AULA_TOLERANCIA_MIN * 60 * 1000);
    if (now < abreEm) return res.status(403).json({ error: 'A aula ainda não está liberada. Volte no horário de início.', status: 'futura' });
    if (now > fim)    return res.status(403).json({ error: 'Esta aula já foi encerrada.', status: 'encerrada' });
    if (!a.aberta)    return res.status(403).json({ error: 'Aula temporariamente indisponível.', status: 'fechada' });
    if (!a.link)      return res.status(409).json({ error: 'O link desta aula ainda não foi definido pelo professor.' });
    await pool.query(
      `INSERT INTO aula_presenca (aula_id, usuario_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [a.id, req.user.id]);
    res.json({ ok: true, link: a.link });
  } catch (err) {
    console.error('[TURMA ENTRAR]', err);
    res.status(500).json({ error: 'Erro ao entrar na aula.' });
  }
});

// ── MASTER: calendário de aulas ao vivo ──────────────────────────────────────
app.get('/master/aulas', masterMiddleware, async (req, res) => {
  try {
    const turma = _turmaNorm(req.query.turma);
    const r = await pool.query(
      `SELECT a.*, (SELECT COUNT(*) FROM aula_presenca p WHERE p.aula_id = a.id) AS presentes
       FROM aulas_ao_vivo a WHERE a.turma = $1 ORDER BY a.numero`, [turma]);
    const now = new Date();
    const aulas = r.rows.map(a => Object.assign({}, a, {
      status: _aulaStatus(a, now),
      presentes: parseInt(a.presentes) || 0
    }));
    res.json({ turma, aulas });
  } catch (err) {
    console.error('[MASTER AULAS GET]', err);
    res.status(500).json({ error: 'Erro ao listar aulas.' });
  }
});

// POST /master/aulas/gerar — cria N aulas semanais (não sobrescreve as já existentes)
app.post('/master/aulas/gerar', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    const turma = _turmaNorm(b.turma);
    const total = Math.min(Math.max(parseInt(b.total) || 10, 1), 40);
    const base = String(b.inicio_data || '').trim(); // 'AAAA-MM-DD'
    if (!/^\d{4}-\d{2}-\d{2}$/.test(base)) return res.status(400).json({ error: 'Data inicial inválida (use AAAA-MM-DD).' });
    const hIni = String(b.hora_inicio || '19:20').trim();
    const hFim = String(b.hora_fim || '21:00').trim();
    const tituloBase = String(b.titulo_base || 'Aula ao vivo').trim();
    const partes = base.split('-').map(Number);
    const Y = partes[0], M = partes[1], D = partes[2];
    let criadas = 0;
    for (let i = 0; i < total; i++) {
      const dt = new Date(Date.UTC(Y, M - 1, D + i * 7));
      const ymd = dt.toISOString().slice(0, 10);
      const inicio = ymd + 'T' + hIni + ':00-03:00';
      const fim    = ymd + 'T' + hFim + ':00-03:00';
      const ins = await pool.query(
        `INSERT INTO aulas_ao_vivo (turma, numero, titulo, inicio, fim)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (turma, numero) DO NOTHING RETURNING id`,
        [turma, i + 1, tituloBase + ' ' + (i + 1), inicio, fim]);
      if (ins.rows.length) criadas++;
    }
    res.json({ ok: true, criadas, turma });
  } catch (err) {
    console.error('[MASTER AULAS GERAR]', err);
    res.status(500).json({ error: 'Erro ao gerar calendário.' });
  }
});

// PUT /master/aulas/:id — edita título, descrição, link, gravação, abertura e datas
app.put('/master/aulas/:id', masterMiddleware, async (req, res) => {
  try {
    const b = req.body || {};
    const abertaVal = (typeof b.aberta === 'boolean') ? b.aberta : null;
    const r = await pool.query(
      `UPDATE aulas_ao_vivo SET
         titulo        = COALESCE($1, titulo),
         descricao     = COALESCE($2, descricao),
         link          = COALESCE($3, link),
         gravacao_url  = COALESCE($4, gravacao_url),
         aberta        = COALESCE($5, aberta),
         inicio        = COALESCE($6, inicio),
         fim           = COALESCE($7, fim),
         atualizado_em = NOW()
       WHERE id = $8 RETURNING *`,
      [
        (b.titulo != null ? b.titulo : null),
        (b.descricao != null ? b.descricao : null),
        (b.link != null ? b.link : null),
        (b.gravacao_url != null ? b.gravacao_url : null),
        abertaVal,
        (b.inicio != null ? b.inicio : null),
        (b.fim != null ? b.fim : null),
        req.params.id
      ]);
    if (!r.rows.length) return res.status(404).json({ error: 'Aula não encontrada.' });
    res.json({ ok: true, aula: r.rows[0] });
  } catch (err) {
    console.error('[MASTER AULAS PUT]', err);
    res.status(500).json({ error: 'Erro ao atualizar aula.' });
  }
});

// DELETE /master/aulas/:id
app.delete('/master/aulas/:id', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('DELETE FROM aulas_ao_vivo WHERE id = $1 RETURNING id', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Aula não encontrada.' });
    res.json({ ok: true });
  } catch (err) {
    console.error('[MASTER AULAS DEL]', err);
    res.status(500).json({ error: 'Erro ao excluir aula.' });
  }
});

// GET /master/aulas/:id/presenca — quem entrou na aula
app.get('/master/aulas/:id/presenca', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT p.usuario_id, p.entrou_em, u.nome, u.sobrenome, u.codigo
       FROM aula_presenca p JOIN usuarios u ON u.id = p.usuario_id
       WHERE p.aula_id = $1 ORDER BY p.entrou_em`, [req.params.id]);
    res.json({ presentes: r.rows });
  } catch (err) {
    console.error('[MASTER PRESENCA]', err);
    res.status(500).json({ error: 'Erro ao buscar presença.' });
  }
});

// ── INICIALIZAR BANCO ────────────────────────────────
async function initDB() {
  // Retry de conexão: o Postgres do Railway pode demorar a aceitar conexões
  // no boot. Tentamos algumas vezes antes de considerar falha, evitando que
  // um soluço transitório do banco derrube o servidor inteiro.
  let conectado = false;
  for (let tentativa = 1; tentativa <= 10 && !conectado; tentativa++) {
    try {
      await pool.query('SELECT 1');
      conectado = true;
    } catch (e) {
      console.warn('[initDB] Banco ainda não disponível (tentativa ' + tentativa + '/10): ' + e.message);
      await new Promise(r => setTimeout(r, 3000));
    }
  }
  if (!conectado) {
    throw new Error('Não foi possível conectar ao banco após 10 tentativas.');
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS usuarios (
      id              SERIAL PRIMARY KEY,
      nome            TEXT NOT NULL,
      sobrenome       TEXT NOT NULL,
      email           TEXT UNIQUE,
      senha_hash      TEXT NOT NULL,
      codigo          TEXT UNIQUE NOT NULL,
      nivel           TEXT NOT NULL DEFAULT 'basic',
      instituicao     TEXT,
      foto_url        TEXT,
      data_nascimento DATE,
      data_inicio     TIMESTAMP DEFAULT NOW(),
      criado_em       TIMESTAMP DEFAULT NOW(),
      whatsapp        TEXT,
      email_confirmado BOOLEAN DEFAULT FALSE,
      turma           INTEGER
    );

    CREATE TABLE IF NOT EXISTS otp_pendentes (
      email       TEXT PRIMARY KEY,
      codigo      TEXT NOT NULL,
      expira_em   TIMESTAMP NOT NULL,
      tentativas  INTEGER DEFAULT 0,
      criado_em   TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS progresso (
      id          SERIAL PRIMARY KEY,
      usuario_id  INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
      semana      INTEGER NOT NULL CHECK (semana >= 0 AND semana <= 15),
      habilidade  TEXT NOT NULL CHECK (habilidade IN ('listening','reading','speaking','writing')),
      concluido   BOOLEAN DEFAULT FALSE,
      concluido_em TIMESTAMP,
      UNIQUE (usuario_id, semana, habilidade)
    );

    CREATE TABLE IF NOT EXISTS progresso_detalhe (
      id          SERIAL PRIMARY KEY,
      usuario_id  INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
      semana      INTEGER NOT NULL,
      habilidade  TEXT NOT NULL,
      passo       INTEGER DEFAULT 0,
      respostas   JSONB DEFAULT '{}',
      atualizado_em TIMESTAMP DEFAULT NOW(),
      UNIQUE (usuario_id, semana, habilidade)
    );

    CREATE INDEX IF NOT EXISTS idx_progresso_usuario ON progresso(usuario_id);
    CREATE INDEX IF NOT EXISTS idx_detalhe_usuario ON progresso_detalhe(usuario_id);
    CREATE INDEX IF NOT EXISTS idx_usuarios_codigo ON usuarios(codigo);
    CREATE INDEX IF NOT EXISTS idx_otp_email ON otp_pendentes(email);

    -- Adicionar status_cadastro se não existir
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='status_cadastro') THEN
        ALTER TABLE usuarios ADD COLUMN status_cadastro TEXT DEFAULT 'pendente'
          CHECK (status_cadastro IN ('pendente','aprovado','rejeitado'));
      END IF;
    END $$;

    CREATE TABLE IF NOT EXISTS sessoes (
      id           SERIAL PRIMARY KEY,
      usuario_id   INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
      ultimo_acesso TIMESTAMP DEFAULT NOW(),
      dispositivo  TEXT,
      UNIQUE(usuario_id)
    );

    CREATE TABLE IF NOT EXISTS mensagens (
      id              SERIAL PRIMARY KEY,
      usuario_id      INTEGER REFERENCES usuarios(id) ON DELETE CASCADE,
      remetente_id    INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
      remetente_tipo  TEXT NOT NULL CHECK (remetente_tipo IN ('aluno','professor')),
      conteudo        TEXT NOT NULL,
      lida            BOOLEAN DEFAULT FALSE,
      criado_em       TIMESTAMP DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_mensagens_usuario ON mensagens(usuario_id);
    CREATE INDEX IF NOT EXISTS idx_mensagens_nao_lidas ON mensagens(usuario_id, remetente_tipo, lida);

    -- Adicionar ultimo_acesso em usuarios se não existir
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='ultimo_acesso') THEN
        ALTER TABLE usuarios ADD COLUMN ultimo_acesso TIMESTAMP;
      END IF;
    END $$;
    -- Adicionar colunas novas se não existirem (migração segura)
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='whatsapp') THEN
        ALTER TABLE usuarios ADD COLUMN whatsapp TEXT;
      END IF;
    END $$;

    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='email_confirmado') THEN
        ALTER TABLE usuarios ADD COLUMN email_confirmado BOOLEAN DEFAULT FALSE;
      END IF;
    END $$;

    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='modulo') THEN
        ALTER TABLE usuarios ADD COLUMN modulo TEXT DEFAULT 'basico-1';
      END IF;
    END $$;

    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                     WHERE table_name='usuarios' AND column_name='turma') THEN
        ALTER TABLE usuarios ADD COLUMN turma INTEGER;
      END IF;
    END $$;

  `);

  // Tabela de declarações de vínculo emitidas (verificáveis por QR)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS declaracoes (
      id            SERIAL PRIMARY KEY,
      codigo        TEXT UNIQUE NOT NULL,
      usuario_id    INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
      aluno_nome    TEXT NOT NULL,
      nivel         TEXT,
      modulo        TEXT,
      instituicao   TEXT,
      emitido_em    TIMESTAMP DEFAULT NOW()
    );
  `);

  // Tabela de snapshots automáticos (backups pré-atualização)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS snapshots (
      id            SERIAL PRIMARY KEY,
      criado_em     TIMESTAMP DEFAULT NOW(),
      motivo        TEXT DEFAULT 'manual',
      total_alunos  INTEGER,
      total_registros INTEGER,
      dados         JSONB NOT NULL
    );

    CREATE TABLE IF NOT EXISTS avaliacao_inicial (
      id             SERIAL PRIMARY KEY,
      usuario_id     INTEGER UNIQUE REFERENCES usuarios(id) ON DELETE CASCADE,
      respostas      JSONB DEFAULT '{}',
      nota_listening INTEGER,
      nota_reading   INTEGER,
      nota_speaking  INTEGER,
      nota_writing   INTEGER,
      nota_geral     INTEGER,
      concluida_em   TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS certificados (
      id             SERIAL PRIMARY KEY,
      codigo         TEXT UNIQUE NOT NULL,
      usuario_id     INTEGER UNIQUE REFERENCES usuarios(id) ON DELETE CASCADE,
      aluno_nome     TEXT NOT NULL,
      curso          TEXT DEFAULT 'Post-Advanced English Course',
      carga_horaria  INTEGER DEFAULT 20,
      nota_listening INTEGER, nota_reading INTEGER, nota_speaking INTEGER, nota_writing INTEGER, nota_geral INTEGER,
      emitido_em     TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS intercambio_inscricoes (
      id               SERIAL PRIMARY KEY,
      codigo           TEXT UNIQUE NOT NULL,
      aluno_nome       TEXT NOT NULL,
      aluno_cpf        TEXT,
      aluno_nascimento TEXT,
      aluno_email      TEXT,
      aluno_fone       TEXT,
      responsavel_nome TEXT,
      responsavel_cpf  TEXT,
      cep              TEXT,
      endereco         TEXT,
      nome_programa    TEXT DEFAULT 'Lenglish Program',
      prog_inicio      TEXT,
      prog_encerramento TEXT,
      carga_semanal    TEXT DEFAULT '17h',
      instituicao      TEXT DEFAULT 'Northern Secondary School',
      curso            TEXT DEFAULT 'Intensive Course of English',
      nacionalidade    TEXT,
      formacao         TEXT,
      passaporte       TEXT,
      moeda            TEXT DEFAULT 'USD',
      valor_global     NUMERIC(10,2) DEFAULT 5200,
      valor_desconto   NUMERIC(10,2) DEFAULT 0,
      valor_final      NUMERIC(10,2) DEFAULT 5200,
      valor_pago       NUMERIC(10,2) DEFAULT 0,
      cotacao          NUMERIC(10,4) DEFAULT 5.29,
      criado_em        TIMESTAMP DEFAULT NOW(),
      atualizado_em    TIMESTAMP DEFAULT NOW()
    );
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS responsavel2_nome TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS responsavel2_cpf TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS ano TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS nome_programa TEXT DEFAULT 'Lenglish Program';
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS prog_inicio TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS prog_encerramento TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS carga_semanal TEXT DEFAULT '17h';
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS instituicao TEXT DEFAULT 'Northern Secondary School';
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS curso TEXT DEFAULT 'Intensive Course of English';
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS nacionalidade TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS formacao TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS passaporte TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS cotacao NUMERIC(10,4) DEFAULT 5.29;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_periodo TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_escola TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_cotacao NUMERIC(10,4);
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_itens JSONB;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_total_usd NUMERIC(12,2);
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_total_brl NUMERIC(12,2);
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_emitido TIMESTAMP;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_desconto NUMERIC(12,2);
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_desconto_moeda TEXT;
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_entrada NUMERIC(12,2);
    ALTER TABLE intercambio_inscricoes ADD COLUMN IF NOT EXISTS df_entrada_moeda TEXT;

    CREATE TABLE IF NOT EXISTS valores_cadastros (
      id            SERIAL PRIMARY KEY,
      codigo        TEXT,
      titulo        TEXT,
      a1_nome       TEXT NOT NULL,
      a1_cpf        TEXT,
      a1_valor      NUMERIC(12,2) DEFAULT 0,
      a2_nome       TEXT,
      a2_cpf        TEXT,
      a2_valor      NUMERIC(12,2) DEFAULT 0,
      desconto      NUMERIC(12,2) DEFAULT 0,
      valor_total   NUMERIC(12,2) DEFAULT 0,
      moeda         TEXT DEFAULT 'BRL',
      cotacao       NUMERIC(10,4) DEFAULT 5.29,
      observacao    TEXT,
      observacao_en TEXT,
      criado_em     TIMESTAMP DEFAULT NOW()
    );
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS codigo TEXT;
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS observacao_en TEXT;
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS pag_entrada NUMERIC(12,2);
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS pag_parcelas INTEGER;
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS pag_venc TEXT;
    ALTER TABLE valores_cadastros ADD COLUMN IF NOT EXISTS pag_obs TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_valores_codigo ON valores_cadastros(codigo);

    CREATE TABLE IF NOT EXISTS entrevista_intercambio (
      id            SERIAL PRIMARY KEY,
      usuario_id    INTEGER NOT NULL,
      pergunta_idx  INTEGER NOT NULL,
      pergunta      TEXT,
      resposta      TEXT,
      criado_em     TIMESTAMP DEFAULT NOW(),
      atualizado_em TIMESTAMP DEFAULT NOW(),
      UNIQUE(usuario_id, pergunta_idx)
    );

    ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS cpf TEXT;

    CREATE TABLE IF NOT EXISTS aulas_ao_vivo (
      id            SERIAL PRIMARY KEY,
      turma         INTEGER NOT NULL,
      numero        INTEGER NOT NULL,
      titulo        TEXT,
      descricao     TEXT,
      inicio        TIMESTAMPTZ NOT NULL,
      fim           TIMESTAMPTZ NOT NULL,
      link          TEXT,
      gravacao_url  TEXT,
      aberta        BOOLEAN DEFAULT TRUE,
      criado_em     TIMESTAMP DEFAULT NOW(),
      atualizado_em TIMESTAMP DEFAULT NOW(),
      UNIQUE(turma, numero)
    );

    CREATE TABLE IF NOT EXISTS aula_presenca (
      id         SERIAL PRIMARY KEY,
      aula_id    INTEGER NOT NULL REFERENCES aulas_ao_vivo(id) ON DELETE CASCADE,
      usuario_id INTEGER NOT NULL,
      entrou_em  TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(aula_id, usuario_id)
    );
  `);

  console.log('✅ Banco de dados inicializado.');
}

// ── START ────────────────────────────────────────────
// Iniciar servidor imediatamente — initDB em background
app.listen(PORT, () => {
  console.log('🚀 Lenglish API rodando na porta ' + PORT);
});

// Inicializar banco em background (não bloqueia o servidor)
initDB().then(() => {

  // Snapshot automático a cada boot do servidor (= a cada deploy no Railway).
  // Garante um ponto de restauração recente sem depender de ação manual.
  // Espera 8s para o banco estar pronto e não competir com o boot.
  setTimeout(function(){
    criarSnapshot('auto-boot-servidor')
      .then(function(r){ console.log('[SNAPSHOT-BOOT] Criado #' + r.id + ' (' + r.total_registros + ' registros)'); })
      .catch(function(e){ console.warn('[SNAPSHOT-BOOT] Falhou (não crítico):', e.message); });
  }, 8000);


// GET /master/criar-teste — cria usuário de teste com status aprovado
app.get('/master/criar-teste', masterMiddleware, async (req, res) => {
  try {
    const bcrypt = require('bcryptjs');
    const senhaHash = await bcrypt.hash('3040@86', 10);
    
    // Verificar se já existe
    const existe = await pool.query(
      'SELECT id, codigo FROM usuarios WHERE email = $1',
      ['marquespaulo86@gmail.com']
    );
    
    if (existe.rows.length > 0) {
      // Atualizar status para aprovado e senha
      await pool.query(
        `UPDATE usuarios SET 
           senha_hash = $1,
           status_cadastro = 'aprovado',
           nivel = 'basic'
         WHERE email = $2`,
        [senhaHash, 'marquespaulo86@gmail.com']
      );
      return res.json({ 
        ok: true, 
        action: 'updated',
        codigo: existe.rows[0].codigo,
        email: 'marquespaulo86@gmail.com',
        senha: '3040@86'
      });
    }
    
    // Criar novo
    function gerarCodigo() {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      let code = 'LG-';
      for (let i = 0; i < 8; i++) {
        if (i === 4) code += '-';
        code += chars[Math.floor(Math.random() * chars.length)];
      }
      return code;
    }
    const codigo = gerarCodigo();
    
    const result = await pool.query(
      `INSERT INTO usuarios 
         (nome, sobrenome, email, senha_hash, codigo, nivel, 
          instituicao, status_cadastro, email_confirmado, data_inicio)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'aprovado',true,NOW())
       RETURNING id, codigo`,
      ['Paulo', 'Marques', 'marquespaulo86@gmail.com', 
       senhaHash, codigo, 'basic',
       'Centro Maranhense de Idiomas e Culturas - CEMIC']
    );
    
    const usuario = result.rows[0];
    
    // Inicializar progresso
    const habilidades = ['listening','reading','speaking','writing'];
    const valores = [];
    const params = [];
    let idx = 1;
    for (let s = 0; s < 16; s++) {
      for (const h of habilidades) {
        valores.push(`($${idx++},$${idx++},$${idx++})`);
        params.push(usuario.id, s, h);
      }
    }
    await pool.query(
      `INSERT INTO progresso (usuario_id,semana,habilidade) 
       VALUES ${valores.join(',')} ON CONFLICT DO NOTHING`,
      params
    );
    
    res.json({ 
      ok: true, 
      action: 'created',
      codigo: usuario.codigo,
      email: 'marquespaulo86@gmail.com',
      senha: '3040@86'
    });
  } catch (err) {
    console.error('Erro criar teste:', err);
    res.status(500).json({ error: 'Erro interno do servidor.' });
  }
});


// DELETE /master/reset-progresso/:email — zera progresso de um usuário
app.delete('/master/reset-progresso/:email', masterMiddleware, async (req, res) => {
  try {
    const email = decodeURIComponent(req.params.email);
    // Buscar usuário
    const user = await pool.query(
      'SELECT id, nome, codigo FROM usuarios WHERE email = $1',
      [email]
    );
    if(user.rows.length === 0){
      return res.status(404).json({ error: 'Usuário não encontrado.' });
    }
    const u = user.rows[0];
    // Zerar progresso
    await pool.query(
      'UPDATE progresso SET concluido = false, concluido_em = NULL WHERE usuario_id = $1',
      [u.id]
    );
    // Zerar progresso detalhe
    await pool.query(
      'DELETE FROM progresso_detalhe WHERE usuario_id = $1',
      [u.id]
    );
    res.json({ ok: true, message: `Progresso de ${u.nome} (${u.codigo}) zerado com sucesso.` });
  } catch(err) {
    console.error('Erro reset progresso:', err);
    res.status(500).json({ error: 'Erro interno do servidor.' });
  }
});


// POST /dict — dicionário bilíngue inglês-português via OpenAI
app.post('/dict', authMiddleware, (req, res) => {
  const { word } = req.body;
  if (!word || !word.trim()) return res.status(400).json({ error: 'Palavra obrigatória.' });
  if (!process.env.OPENAI_API_KEY) return res.status(500).json({ error: 'API não configurada.' });

  const https = require('https');
  const w = word.trim();
  const prompt = 'You are a bilingual EN-PT dictionary for Brazilian students. For the English word "' + w + '" reply ONLY with this JSON and nothing else: {"word":"' + w + '","phonetic":"IPA pronunciation","translation":"traducao em portugues","example":"example sentence in English","example_pt":"traducao do exemplo em portugues"}';

  const bodyData = JSON.stringify({
    model: 'gpt-4o-mini',
    max_tokens: 300,
    temperature: 0,
    messages: [{ role: 'user', content: prompt }]
  });

  const options = {
    hostname: 'api.openai.com',
    path: '/v1/chat/completions',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY,
      'Content-Length': Buffer.byteLength(bodyData)
    },
    timeout: 15000
  };

  const chunks = [];
  const req2 = https.request(options, (r2) => {
    r2.on('data', c => chunks.push(c));
    r2.on('end', () => {
      try {
        const raw = JSON.parse(Buffer.concat(chunks).toString());
        const txt = (raw.choices && raw.choices[0] && raw.choices[0].message && raw.choices[0].message.content) || '';
        console.log('[DICT] resposta OpenAI:', txt.substring(0, 100));
        let entry;
        try { entry = JSON.parse(txt.trim()); }
        catch(_) {
          const m = txt.match(/\{[\s\S]+\}/);
          if (m) { entry = JSON.parse(m[0]); }
          else { throw new Error('no json: ' + txt.substring(0, 80)); }
        }
        res.json(entry);
      } catch(e) {
        console.error('[DICT] parse:', e.message);
        res.status(500).json({ error: 'Erro ao processar.' });
      }
    });
  });
  req2.on('error', e => { console.error('[DICT] net:', e.message); res.status(500).json({ error: 'Erro de rede.' }); });
  req2.on('timeout', () => { req2.destroy(); res.status(504).json({ error: 'Timeout.' }); });
  req2.write(bodyData);
  req2.end();
});


// GET /master/relatorio/:id — dados completos para PDF de desempenho
app.get('/master/relatorio/:id', masterMiddleware, async (req, res) => {
  try {
    const u = await pool.query(
      'SELECT id, nome, sobrenome, email, codigo, nivel, instituicao, data_inicio FROM usuarios WHERE id = $1',
      [req.params.id]
    );
    if (u.rows.length === 0) return res.status(404).json({ error: 'Aluno não encontrado.' });

    const prog = await pool.query(
      `SELECT semana, habilidade, concluido, concluido_em
       FROM progresso WHERE usuario_id = $1 ORDER BY semana, habilidade`,
      [req.params.id]
    );

    const NIVEL = { basic: 'Basic (A1→A2)', pre: 'Pre-intermediate (A2→B1)', inter: 'Intermediate (B1→B2)', adv: 'Advanced (B2→C1)' };
    const SKILLS = ['listening', 'reading', 'speaking', 'writing'];

    // Montar relatório semana a semana
    const semanas = [];
    for (let s = 0; s < 16; s++) {
      const hab = {};
      SKILLS.forEach(sk => {
        const row = prog.rows.find(p => parseInt(p.semana) === s && p.habilidade === sk);
        hab[sk] = row ? { concluido: row.concluido, data: row.concluido_em } : { concluido: false, data: null };
      });
      const concluidas = SKILLS.filter(sk => hab[sk].concluido).length;
      semanas.push({ semana: s + 1, habilidades: hab, concluidas, completa: concluidas === 4 });
    }

    const total_completas = semanas.filter(s => s.completa).length;

    res.json({
      aluno: {
        ...u.rows[0],
        nivel_nome: NIVEL[u.rows[0].nivel] || u.rows[0].nivel,
        data_inicio_fmt: u.rows[0].data_inicio ? new Date(u.rows[0].data_inicio).toLocaleDateString('pt-BR') : '—'
      },
      semanas,
      resumo: {
        semanas_completas: total_completas,
        percentual_geral: Math.round(total_completas / TOTAL_SEMANAS_PROGRAMA * 100),
        habilidades_concluidas: prog.rows.filter(p => p.concluido).length,
        total_habilidades: prog.rows.length
      }
    });
  } catch (err) {
    console.error('[RELATORIO]', err);
    res.status(500).json({ error: 'Erro ao gerar relatório.' });
  }
});


// POST /asst — assistente de dúvidas bilíngue
app.post('/asst', authMiddleware, (req, res) => {
  const { question, context } = req.body;
  if (!question || !question.trim()) return res.status(400).json({ error: 'Pergunta obrigatória.' });
  if (!process.env.ANTHROPIC_API_KEY) return res.status(500).json({ error: 'API não configurada.' });

  const https = require('https');
  const prompt = 'You are a bilingual English/Portuguese teaching assistant for Brazilian students learning English.'
    + ' Context: ' + (context || 'CEFR A1-A2 English learner.')
    + ' The student asks: "' + question.trim() + '".'
    + ' Respond in BILINGUAL format: explain in Portuguese first, then give English examples.'
    + ' Be friendly, concise and encouraging. Max 120 words.';

  const bodyData = JSON.stringify({
    model: 'claude-haiku-4-5-20251001',
    max_tokens: 400,
    messages: [{ role: 'user', content: prompt }]
  });

  const options = {
    hostname: 'api.anthropic.com',
    path: '/v1/messages',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
      'Content-Length': Buffer.byteLength(bodyData)
    },
    timeout: 20000
  };

  const chunks = [];
  const req2 = https.request(options, (r2) => {
    r2.on('data', c => chunks.push(c));
    r2.on('end', () => {
      try {
        const raw = JSON.parse(Buffer.concat(chunks).toString());
        const text = (raw.content && raw.content[0] && raw.content[0].text) || '';
        res.json({ text });
      } catch(e) {
        res.status(500).json({ error: 'Erro ao processar resposta.' });
      }
    });
  });
  req2.on('error', () => res.status(500).json({ error: 'Erro de rede.' }));
  req2.on('timeout', () => { req2.destroy(); res.status(504).json({ error: 'Timeout.' }); });
  req2.write(bodyData);
  req2.end();
});

// POST /speaking-fb — feedback de speaking via IA
app.post('/speaking-fb', authMiddleware, (req, res) => {
  const { transcript, prompts, cefr } = req.body;
  if (!transcript || !transcript.trim()) return res.status(400).json({ error: 'Transcrição obrigatória.' });
  if (!process.env.ANTHROPIC_API_KEY) return res.status(500).json({ error: 'API não configurada.' });

  const https = require('https');
  const prompt = 'You are an encouraging English speaking coach for Brazilian students at CEFR level ' + (cefr || 'A1-A2') + '.'
    + ' The student was asked to speak about: "' + (prompts || '') + '".'
    + ' Their spoken response (transcribed): "' + transcript.trim() + '".'
    + ' Give feedback in BILINGUAL format (Portuguese + English examples).'
    + ' Structure: 1) O que foi bom (2 points) 2) O que melhorar (2 points) 3) Uma frase modelo em inglês.'
    + ' Be encouraging. Max 150 words.';

  const bodyData = JSON.stringify({
    model: 'claude-haiku-4-5-20251001',
    max_tokens: 500,
    messages: [{ role: 'user', content: prompt }]
  });

  const options = {
    hostname: 'api.anthropic.com',
    path: '/v1/messages',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
      'Content-Length': Buffer.byteLength(bodyData)
    },
    timeout: 30000
  };

  const chunks = [];
  const req2 = https.request(options, (r2) => {
    r2.on('data', c => chunks.push(c));
    r2.on('end', () => {
      try {
        const raw = JSON.parse(Buffer.concat(chunks).toString());
        const text = (raw.content && raw.content[0] && raw.content[0].text) || '';
        res.json({ text });
      } catch(e) {
        res.status(500).json({ error: 'Erro ao processar resposta.' });
      }
    });
  });
  req2.on('error', () => res.status(500).json({ error: 'Erro de rede.' }));
  req2.on('timeout', () => { req2.destroy(); res.status(504).json({ error: 'Timeout.' }); });
  req2.write(bodyData);
  req2.end();
});


// POST /speaking-transcribe — transcreve áudio do aluno via OpenAI Whisper.
// Fallback do Speaking para navegadores que bloqueiam a Web Speech API
// (navegadores in-app, iOS fora do Safari). Recebe o áudio em base64.
app.post('/speaking-transcribe', transcribeLimiter, authMiddleware, (req, res) => {
  const { audio, mime } = req.body || {};
  if (!audio || typeof audio !== 'string') {
    return res.status(400).json({ error: 'Áudio obrigatório.' });
  }
  if (!process.env.OPENAI_API_KEY) {
    return res.status(500).json({ error: 'Transcrição não configurada.' });
  }

  let audioBuf;
  try { audioBuf = Buffer.from(audio, 'base64'); } catch (_) { audioBuf = null; }
  if (!audioBuf || audioBuf.length < 512) {
    return res.status(400).json({ error: 'Áudio inválido ou muito curto.' });
  }
  // Teto de segurança (~2.5 MB de áudio bruto)
  if (audioBuf.length > 12 * 1024 * 1024) {
    return res.status(413).json({ error: 'Áudio muito longo. Grave respostas de até ~3 minutos.' });
  }

  // Extensão coerente com o container (Whisper usa o nome do arquivo como dica)
  const m = String(mime || '').toLowerCase();
  let ext = 'webm';
  if (m.indexOf('mp4') >= 0 || m.indexOf('m4a') >= 0 || m.indexOf('aac') >= 0) ext = 'mp4';
  else if (m.indexOf('mpeg') >= 0 || m.indexOf('mp3') >= 0) ext = 'mp3';
  else if (m.indexOf('ogg') >= 0) ext = 'ogg';
  else if (m.indexOf('wav') >= 0) ext = 'wav';
  const contentType = m || ('audio/' + ext);

  const https = require('https');
  const boundary = '----lenglish' + Date.now().toString(16);
  const field = (name, value) =>
    Buffer.from('--' + boundary + '\r\nContent-Disposition: form-data; name="' + name + '"\r\n\r\n' + value + '\r\n');
  const fileHead = Buffer.from(
    '--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="audio.' + ext + '"\r\n' +
    'Content-Type: ' + contentType + '\r\n\r\n'
  );
  const tail = Buffer.from('\r\n--' + boundary + '--\r\n');
  const bodyBuf = Buffer.concat([
    field('model', 'whisper-1'),
    field('language', 'en'),
    field('response_format', 'json'),
    field('temperature', '0'),
    fileHead, audioBuf, tail
  ]);

  const options = {
    hostname: 'api.openai.com',
    path: '/v1/audio/transcriptions',
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY,
      'Content-Type': 'multipart/form-data; boundary=' + boundary,
      'Content-Length': bodyBuf.length,
    },
    timeout: 45000,
  };

  const chunks = [];
  const request = https.request(options, (response) => {
    response.on('data', (c) => chunks.push(c));
    response.on('end', () => {
      const raw = Buffer.concat(chunks).toString();
      if (response.statusCode === 200) {
        try {
          const text = (JSON.parse(raw).text || '').trim();
          return res.json({ text });
        } catch (_) {
          return res.status(502).json({ error: 'Falha ao ler transcrição.' });
        }
      }
      console.error('[TRANSCRIBE] OpenAI erro:', response.statusCode, raw.substring(0, 200));
      let errMsg = 'Erro ao transcrever o áudio.';
      try { errMsg = JSON.parse(raw)?.error?.message || errMsg; } catch (_) {}
      res.status(502).json({ error: errMsg, openai_status: response.statusCode });
    });
  });
  request.on('error', (err) => {
    console.error('[TRANSCRIBE] Erro de rede:', err.message);
    res.status(500).json({ error: 'Erro ao transcrever. Tente novamente.' });
  });
  request.on('timeout', () => { request.destroy(); res.status(504).json({ error: 'Timeout ao transcrever.' }); });
  request.write(bodyBuf);
  request.end();
});


// GET /master/relatorio-detalhado/:id — relatório pedagógico completo
app.get('/master/relatorio-detalhado/:id', masterMiddleware, async (req, res) => {
  try {
    const uid = req.params.id;

    const u = await pool.query(
      `SELECT id, nome, sobrenome, email, codigo, nivel, instituicao,
              data_inicio, ultimo_acesso
       FROM usuarios WHERE id = $1`,
      [uid]
    );
    if (u.rows.length === 0) return res.status(404).json({ error: 'Aluno não encontrado.' });

    const prog = await pool.query(
      `SELECT semana, habilidade, concluido, concluido_em
       FROM progresso WHERE usuario_id = $1 ORDER BY semana, habilidade`,
      [uid]
    );

    const det = await pool.query(
      `SELECT semana, habilidade, passo, respostas, atualizado_em
       FROM progresso_detalhe WHERE usuario_id = $1 ORDER BY semana, habilidade`,
      [uid]
    );

    const NIVEL = {
      basic: 'Basic (A1→A2)', pre: 'Pre-intermediate (A2→B1)',
      inter: 'Intermediate (B1→B2)', adv: 'Advanced (B2→C1)'
    };
    const SKILLS = ['listening', 'reading', 'speaking', 'writing'];

    // Helper: verifica se uma entrada de resposta está correta,
    // suportando tanto o formato novo (objeto com .correct) quanto o legado (boolean)
    function isCorrect(entry) {
      if (entry && typeof entry === 'object' && 'correct' in entry) return entry.correct === true;
      return entry === true || entry === 'correct';
    }

    // Helper: extrai detalhe de erro legível (questão, escolha do aluno, resposta certa)
    function extractErroDetalhe(key, qi, entry, tipo) {
      if (!entry || typeof entry !== 'object' || !('chosen_text' in entry)) return null;
      return {
        tipo,
        pergunta: entry.question || entry.sentence || ('Questão ' + (parseInt(qi) + 1)),
        resposta_aluno: entry.chosen_text || '—',
        resposta_correta: entry.correct_text || '—',
      };
    }

    const semanas = [];
    for (let s = 0; s < 16; s++) {
      const habilidades = {};
      SKILLS.forEach(sk => {
        const row = prog.rows.find(p => parseInt(p.semana) === s && p.habilidade === sk);
        const detRow = det.rows.find(d => parseInt(d.semana) === s && d.habilidade === sk);
        let respostas = {};
        try { respostas = detRow && detRow.respostas ? (typeof detRow.respostas === 'string' ? JSON.parse(detRow.respostas) : detRow.respostas) : {}; }
        catch(_) { respostas = {}; }

        let acertos = 0, total_q = 0;
        let erros = []; // lista de erros específicos para análise pedagógica

        Object.keys(respostas).forEach(key => {
          const isQuestionBlock = ['mc_','tf_','grammar_','vocab_'].some(p => key.startsWith(p));
          if (!isQuestionBlock) return;
          const bloco = respostas[key];
          if (!bloco || typeof bloco !== 'object') return;

          const tipo = key.startsWith('mc_') ? 'Múltipla escolha'
                     : key.startsWith('tf_') ? 'Verdadeiro/Falso'
                     : key.startsWith('grammar_') ? 'Gramática'
                     : 'Vocabulário';

          Object.keys(bloco).forEach(qi => {
            total_q++;
            const entry = bloco[qi];
            const ok = isCorrect(entry);
            if (ok) {
              acertos++;
            } else {
              const detalhe = extractErroDetalhe(key, qi, entry, tipo);
              if (detalhe) erros.push(detalhe);
            }
          });
        });

        habilidades[sk] = {
          concluido:    row ? row.concluido : false,
          concluido_em: row ? row.concluido_em : null,
          passo_atual:  detRow ? detRow.passo : 0,
          atualizado_em: detRow ? detRow.atualizado_em : null,
          acertos,
          total_questoes: total_q,
          pct_acerto: total_q > 0 ? Math.round(acertos / total_q * 100) : null,
          erros: erros.slice(0, 8), // limitar para não sobrecarregar o prompt
          respostas,
        };
      });

      const concluidas = SKILLS.filter(sk => habilidades[sk].concluido).length;
      semanas.push({
        semana: s + 1,
        habilidades,
        concluidas,
        completa: concluidas === 4,
      });
    }

    const total_completas = semanas.filter(s => s.completa).length;
    const total_hab_concluidas = semanas.reduce((acc, s) =>
      acc + SKILLS.filter(sk => s.habilidades[sk].concluido).length, 0);

    let total_acertos = 0, total_questoes = 0;
    semanas.forEach(s => {
      SKILLS.forEach(sk => {
        total_acertos  += s.habilidades[sk].acertos || 0;
        total_questoes += s.habilidades[sk].total_questoes || 0;
      });
    });

    res.json({
      aluno: {
        ...u.rows[0],
        nivel_nome: NIVEL[u.rows[0].nivel] || u.rows[0].nivel,
        data_inicio_fmt: u.rows[0].data_inicio
          ? new Date(u.rows[0].data_inicio).toLocaleDateString('pt-BR') : '—',
        ultimo_acesso_fmt: u.rows[0].ultimo_acesso
          ? new Date(u.rows[0].ultimo_acesso).toLocaleString('pt-BR') : '—',
      },
      semanas,
      resumo: {
        semanas_completas:     total_completas,
        percentual_geral:      Math.round(total_completas / TOTAL_SEMANAS_PROGRAMA * 100),
        habilidades_concluidas: total_hab_concluidas,
        total_habilidades:     prog.rows.length,
        media_acertos:         total_questoes > 0 ? Math.round(total_acertos / total_questoes * 100) : null,
        total_acertos,
        total_questoes,
      }
    });
  } catch (err) {
    console.error('[REL-DET]', err);
    res.status(500).json({ error: 'Erro ao gerar relatório detalhado.' });
  }
});


// POST /master/relatorio-pedagogico/:id — análise descritiva por IA
app.post('/master/relatorio-pedagogico/:id', masterMiddleware, async (req, res) => {
  if (!process.env.ANTHROPIC_API_KEY) return res.status(500).json({ error: 'API não configurada.' });

  try {
    const uid = req.params.id;
    const { semanas_data, aluno_info } = req.body;

    const nomeAluno   = (aluno_info && aluno_info.nome)             || 'o aluno';
    const nivel       = (aluno_info && aluno_info.nivel)            || 'basic';
    const semComp     = (aluno_info && aluno_info.semanas_completas) || 0;
    const pctGeral    = (aluno_info && aluno_info.pct_geral)        || 0;

    // ── Mapa pedagógico fixo das semanas (do activities.js) ──────────────
    const SEMANAS_CONTEUDO = {
      1: {
        tema: "Diagnostic Week — First Day at the Language Centre",
        topicos: ["Apresentacao pessoal","Verbo TO BE","Pronomes pessoais e possessivos","Numeros, nacionalidades, profissoes"],
        grammar: "Verbo TO BE — presente simples (afirmativa, negativa, interrogativa)",
        writing_min: 60,
        reading_text: "Tres perfis: Tom, Fatima, Lucas — identidade, rotinas e preferencias",
        speaking_context: "Apresentacao pessoal e perguntas sobre identidade"
      },
      2: {
        tema: "Daily Routines — A Morning at Home",
        topicos: ["Vocabulario de rotina diaria","Adverbios de frequencia (always, usually, often, sometimes, never)","Expressoes de tempo (first, then, after that, finally)","Present Simple — habitos"],
        grammar: "Adverbios de frequencia — posicao na frase (antes do verbo principal, depois do TO BE)",
        writing_min: 80,
        reading_text: "Rotinas de Hana (Toquio), Pedro (Buenos Aires), Amina (Nairobi)",
        speaking_context: "Descricao de rotina matinal com expressoes de tempo"
      },
      3: {
        tema: "At School — Subjects and Timetables",
        topicos: ["Vocabulario escolar (subject, timetable, break, classmate, homework)","Question words (What, When, Where, Who, How)","Present Simple — perguntas e negativas (do/does, dont/doesnt)"],
        grammar: "Present Simple — questions e negatives com DO/DOES (base verb sem -s depois de does)",
        writing_min: 90,
        reading_text: "Tom (Londres), Yuki (Osaka), Marco (Sao Paulo) descrevem rotina escolar",
        speaking_context: "Perguntas e respostas sobre vida escolar com question words"
      },
      4: {
        tema: "Free Time and Hobbies",
        topicos: ["Vocabulario de hobbies e tempo livre","Modal CAN para habilidade (I can play, she cant swim)","Comparacao de hobbies entre culturas","Conectores: although, however, but"],
        grammar: "CAN / CANT — habilidade (mesma forma para todos os sujeitos, sem -s; base verb depois)",
        writing_min: 100,
        reading_text: "Elena (Espanha/flamenco), Daniel (Africa do Sul/fotografia), Mei (Taiwan/selos), Tomas (Portugal/skate)",
        speaking_context: "Descrever hobbies e habilidades usando can e cant com exemplos pessoais"
      },
      5: {
        tema: "Food and Health — What Do You Usually Eat?",
        topicos: ["Vocabulario de alimentos e refeicoes","There is/are + some (afirmativas) / any (negativas e perguntas)","Much/many com contaveis e incontaveis","Habitos alimentares e saude"],
        grammar: "There is/There are + some/any (some em positivas, any em negativas e perguntas)",
        writing_min: 110,
        reading_text: "Carlos (Mexico), Fatima (Marrocos), Kenji (Japao), Sofia (Sao Paulo) — habitos alimentares",
        speaking_context: "Descrever comida em casa usando there is/are some/any em contexto real"
      },
      6: {
        tema: "A Memorable Trip — Travelling and Past Events",
        topicos: ["Vocabulario de viagem (historic, spectacular, steep, stunning, nostalgic)","Past Simple — verbos regulares (-ed) e irregulares (go/went, fly/flew, wake/woke, eat/ate, take/took, feel/felt)","Negative: didnt + base verb","Questions: Did + subject + base verb?","Sequencing connectors: first, then, after that, on the second day, finally"],
        grammar: "Past Simple — regulares (+ed) e irregulares: go/went, fly/flew, wake/woke, eat/ate, take/took, feel/felt, find/found, meet/met, see/saw. Negative: didnt + base verb. Question: Did + base verb?",
        writing_min: 120,
        reading_text: "Isabela (Brasil/Dublin), Marcus (Africa do Sul/Sudeste Asiatico), Yuki (Japao/competicao de robotica) — viagens marcantes",
        speaking_context: "Narrar uma viagem memoravel usando Past Simple e conectores de sequencia (first, then, finally)"
      },
      7: {
        tema: "People and Appearance — WAS / WERE",
        topicos: ["Vocabulario de aparencia (slim, stocky, elegant, outgoing, dependable)","WAS/WERE — Past Simple do verbo TO BE","Negative: wasnt / werent","Questions: Was he...? / Were they...?","Descricao de personalidade e aparencia no passado","Carta informal como genero textual"],
        grammar: "WAS (I/he/she/it) e WERE (you/we/they) — passado do TO BE. Negative: wasnt/werent. Question: Was/Were + subject? Nao confundir com Past Simple de verbos de acao.",
        writing_min: 130,
        reading_text: "Carta de Maria (68 anos) para a neta Luisa — descrevendo professor Sr. Ferreira, amiga Beatriz e colega Rodrigo da epoca escolar",
        speaking_context: "Descrever pessoas do passado usando WAS/WERE e vocabulario de aparencia e personalidade"
      },
      8: {
        tema: "City Life — Present Continuous vs Present Simple",
        topicos: ["Vocabulario urbano (buzzing, pram, fountain, pavement, redirecting)","Present Continuous (am/is/are + verb-ing) para acoes em progresso","Contraste: Present Simple (habitos) vs Present Continuous (agora)","Spelling do -ing (running, writing, eating)","Negativa: isnt/arent + ing. Pergunta: Is/Are + sujeito + ing?"],
        grammar: "Present Continuous: am/is/are + verb-ing para acoes acontecendo AGORA. Contraste com Present Simple para habitos. Spelling: double consonant (run/running), drop e (write/writing).",
        writing_min: 140,
        reading_text: "Priya em Mumbai: Texto A (rotina diaria em Present Simple) vs Texto B (o que esta acontecendo agora em Present Continuous)",
        speaking_context: "Descrever o ambiente ao redor usando Present Continuous e contrastar com habitos em Present Simple"
      },
      9: {
        tema: "Plans & Future — GOING TO",
        topicos: ["Vocabulario de planos e viagem (scenic route, explore, rented, relax)","GOING TO para planos e intencoes futuras (am/is/are + going to + verbo base)","Negativa: am/is/are + not + going to + verbo","Pergunta: Am/Is/Are + sujeito + going to...?","Reducao 'gonna' na fala natural","Dar razoes para planos com 'because'"],
        grammar: "GOING TO: subject + am/is/are + going to + verbo base, para planos e intencoes futuras ja decididas. Negativa: not apos am/is/are. Pergunta: auxiliar primeiro. Sempre verbo base apos 'going to'.",
        writing_min: 150,
        reading_text: "Tres amigos (Layla, Marco, Sofia) descrevendo seus planos de verao usando going to — voluntariado, descanso e pequeno negocio",
        speaking_context: "Falar sobre planos e intencoes futuras usando going to, incluindo plano negativo e razoes"
      },
      10: {
        tema: "Places & Comparisons — Comparatives & Superlatives",
        topicos: ["Vocabulario de lugares (crowded, affordable, convenient, peaceful, spacious)","Comparativos: adjetivos curtos + -er + than (bigger than)","Comparativos: adjetivos longos more + adj + than (more expensive than)","Superlativos: the + -est / the most (the biggest, the most convenient)","Irregulares: good/better/best, bad/worse/worst, far/further","Estrutura not as ... as (menos que)","Video no listening (comparar cidade e campo)"],
        grammar: "Comparativos comparam DUAS coisas com than. Superlativos comparam TRES+ com the. Curtos: -er/-est. Longos: more/most. Irregulares: good-better-best, bad-worse-worst. not as...as = menos que.",
        writing_min: 160,
        reading_text: "Marina comparando tres cidades (Riverton, Greenfield, Hillside) para decidir onde morar, usando comparativos e superlativos",
        speaking_context: "Comparar lugares e opcoes usando comparativos e superlativos, dar recomendacao com justificativa"
      },
      11: {
        tema: "Experiences — Present Perfect",
        topicos: ["Vocabulario de experiencias (abroad, achievement, recently, so far)","Present Perfect: have/has + participio passado","Uso para experiencias de vida sem dizer QUANDO","ever (perguntas), never (= nunca), already, yet, just","Participios irregulares (been, seen, gone, eaten, done, written)","have been (foi e voltou) vs have gone (ainda la)"],
        grammar: "Present Perfect: have/has + participio passado, para experiencias de vida sem dizer quando. ever em perguntas, never = nunca, already/yet/just. Participios irregulares. have been vs have gone.",
        writing_min: 170,
        reading_text: "Tres pessoas (Daniela viajante, Rafael musico, Yara voluntaria) descrevendo experiencias de vida com Present Perfect",
        speaking_context: "Falar sobre experiencias de vida com Present Perfect e perguntar Have you ever...?"
      },
      12: {
        tema: "The Future — Predictions, Plans & Conditions",
        topicos: ["will para previsoes/opinioes, decisoes rapidas, promessas e ofertas","going to para planos decididos e previsoes com evidencia","First Conditional (if + present, ... will)","Future Continuous (will be + -ing)","won't (= will not); contracoes 'll"],
        grammar: "Futuro: WILL vs GOING TO; First Conditional (if + presente, ... will); Future Continuous (will be + -ing).",
        writing_min: 200,
        reading_text: "Technology Tomorrow / Bruno's Plans / Sofia's Resolutions — previsoes, planos e resolucoes",
        speaking_context: "Fazer previsoes, falar de planos, decisoes espontaneas e opinioes sobre o futuro"
      },
      13: {
        tema: "Hypotheticals & Regrets — 2nd & 3rd Conditionals",
        topicos: ["Second Conditional (if + passado, ... would) para o irreal presente","Third Conditional (if + past perfect, ... would have) para o irreal passado","wish / if only para arrependimentos","were para todas as pessoas (If I were you...)","would have (nunca 'would of')"],
        grammar: "Second & Third Conditionals; wish/if only (arrependimentos no presente e no passado).",
        writing_min: 220,
        reading_text: "The Science of Regret / A Letter I Never Sent — escolhas e arrependimentos",
        speaking_context: "Discutir dilemas hipoteticos, dar conselhos, expressar arrependimentos e debater"
      },
      14: {
        tema: "Journeys & Achievements — Present Perfect Continuous & Past Perfect",
        topicos: ["Present Perfect Continuous (have/has been + -ing) para duracao/atividade em curso","for / since; How long...?","Past Perfect (had + participio) para o passado antes do passado","hadn't; Had you...?; by the time / already / before","contraste com Present Perfect e Past Simple"],
        grammar: "Present Perfect Continuous (duracao) e Past Perfect (o passado antes do passado).",
        writing_min: 220,
        reading_text: "The 'Overnight' Success / Why Effort Beats Talent — esforco e conquista ao longo do tempo",
        speaking_context: "Falar de atividades em curso (How long have you been...?) e narrar o passado em ordem"
      },
      15: {
        tema: "Reported Speech — What Did They Say?",
        topicos: ["say (that) vs tell someone (that)","backshift de tempos (presente->passado, will->would, can->could)","perguntas relatadas: ask + if/whether e ordem de afirmativa","comandos: tell/ask + (not) to + infinitivo","mudancas de tempo/lugar/pronome (today->that day, here->there)"],
        grammar: "Reported Speech: statements (say/tell), questions (ask if/whether), commands (tell to), backshift e mudancas de tempo/pronome.",
        writing_min: 220,
        reading_text: "The Whisper Game / What the Star Really Said — como o discurso indireto distorce mensagens",
        speaking_context: "Relatar conversas, entrevistas e recados (said/told/asked) com backshift correto"
      },
      16: {
        tema: "Correlative Conjunctions — Connecting Ideas",
        topicos: ["both...and (verbo plural)","either...or / neither...nor (verbo concorda com o mais proximo)","not only...but also (enfase; inversao apos 'Not only')","whether...or (alternativas para o mesmo ponto)","both of / either of / neither of + substantivo plural; estrutura paralela"],
        grammar: "Correlative conjunctions: both...and, either...or, neither...nor, not only...but also, whether...or; concordancia com o sujeito mais proximo e estrutura paralela.",
        writing_min: 240,
        reading_text: "The Trouble with Either/Or / The Double Life of Dr Adaeze Okafor — falsas dicotomias e argumentos equilibrados",
        speaking_context: "Conectar, contrastar e enfatizar ideias; concordar/discordar (Neither do I) e expor um falso either/or"
      }
    };

    // ── Construir dados de desempenho por semana/habilidade ───────────────
    let dadosPorSemana = [];
    let totalAcertos = 0, totalQuestoes = 0;
    let habConcluidas = { listening:0, reading:0, speaking:0, writing:0 };
    let semanasFeitas = 0;

    if (semanas_data && semanas_data.length) {
      semanas_data.forEach(s => {
        const habsDone = Object.keys(s.habilidades || {})
          .filter(sk => s.habilidades[sk] && s.habilidades[sk].concluido);
        if (!habsDone.length) return;
        semanasFeitas++;

        const conteudo = SEMANAS_CONTEUDO[s.semana] || {};
        const semInfo = {
          semana: s.semana,
          tema: conteudo.tema || `Semana ${s.semana}`,
          completa: s.completa,
          habilidades: {}
        };

        habsDone.forEach(sk => {
          habConcluidas[sk]++;
          const h = s.habilidades[sk];
          let ac = 0, tot = 0;
          let textoEscrito = '';
          let falasTranscrita = '';

          if (h.respostas) {
            Object.keys(h.respostas).forEach(key => {
              if (['mc_','tf_','grammar_','vocab_'].some(p => key.startsWith(p))) {
                const bloco = h.respostas[key];
                if (bloco && typeof bloco === 'object') {
                  Object.keys(bloco).forEach(qi => {
                    tot++; if (bloco[qi] === true) ac++;
                  });
                }
              }
            });
            if (h.respostas.write_text) textoEscrito = String(h.respostas.write_text).substring(0,400);
            if (h.respostas.speaking_transcript) falasTranscrita = String(h.respostas.speaking_transcript).substring(0,300);
          }

          totalAcertos  += ac;
          totalQuestoes += tot;

          semInfo.habilidades[sk] = {
            pct: h.pct_acerto !== null && h.pct_acerto !== undefined ? h.pct_acerto : (tot > 0 ? Math.round(ac/tot*100) : null),
            acertos: ac, total: tot,
            data: h.concluido_em ? new Date(h.concluido_em).toLocaleDateString('pt-BR') : null,
            texto: textoEscrito,
            fala: falasTranscrita,
            erros: h.erros || [],
          };
        });
        dadosPorSemana.push(semInfo);
      });
    }

    // ── Montar bloco de dados para o prompt ───────────────────────────────
    let blocoDesempenho = '';
    dadosPorSemana.forEach(s => {
      const c = SEMANAS_CONTEUDO[s.semana] || {};
      blocoDesempenho += `\n\n═══ SEMANA ${s.semana}: ${s.tema} ${s.completa ? '[COMPLETA]' : '[PARCIAL]'} ═══`;
      blocoDesempenho += `\nConteúdo trabalhado: ${(c.topicos||[]).join(' | ')}`;
      blocoDesempenho += `\nFoco gramatical: ${c.grammar || 'N/D'}`;

      const SKILL_LABEL = {listening:'LISTENING',reading:'READING',speaking:'SPEAKING',writing:'WRITING'};
      Object.entries(s.habilidades).forEach(([sk, h]) => {
        blocoDesempenho += `\n\n  [${SKILL_LABEL[sk]}]`;
        if (h.pct !== null) {
          blocoDesempenho += ` — ${h.pct}% de acerto`;
          if (h.total > 0) blocoDesempenho += ` (${h.acertos}/${h.total} questões)`;
          if (h.data) blocoDesempenho += ` — concluído em ${h.data}`;
        } else {
          blocoDesempenho += ` — concluído (sem registro de questões individuais)`;
        }
        if (sk === 'writing' && c.writing_min) {
          blocoDesempenho += `\n  Tarefa de escrita: produção mínima de ${c.writing_min} palavras | tema: ${c.tema || 'N/D'}`;
        }
        if (sk === 'reading' && c.reading_text) {
          blocoDesempenho += `\n  Textos lidos: ${c.reading_text}`;
        }
        if (sk === 'speaking' && c.speaking_context) {
          blocoDesempenho += `\n  Contexto oral: ${c.speaking_context}`;
        }
        if (h.texto) blocoDesempenho += `\n  Amostra de escrita: "${h.texto}"`;
        if (h.fala)  blocoDesempenho += `\n  Transcrição de fala: "${h.fala}"`;
        if (h.erros && h.erros.length) {
          blocoDesempenho += `\n  Erros específicos registrados:`;
          h.erros.forEach(e => {
            blocoDesempenho += `\n    • [${e.tipo}] "${e.pergunta}" — aluno respondeu "${e.resposta_aluno}", correto era "${e.resposta_correta}"`;
          });
        }
      });
    });

    if (!blocoDesempenho) {
      blocoDesempenho = '\nNenhuma atividade concluída registrada no sistema. O aluno está no início do programa.';
    }

    const mediaAcertos = totalQuestoes > 0 ? Math.round(totalAcertos/totalQuestoes*100) : null;
    const perfilEstatistico = `Semanas completas: ${semComp}/${TOTAL_SEMANAS_PROGRAMA} (${pctGeral}%) | Habilidades: L=${habConcluidas.listening} R=${habConcluidas.reading} S=${habConcluidas.speaking} W=${habConcluidas.writing} | Média de acertos: ${mediaAcertos !== null ? mediaAcertos+'%' : 'sem dados'}`;

    // ── Prompt pedagógico ─────────────────────────────────────────────────
    const prompt = `Você é um especialista em avaliação de inglês como língua estrangeira (EFL), com sólida formação em descritores CEFR A1-A2 e experiência em ensino comunicativo de idiomas.

Produza um RELATÓRIO PEDAGÓGICO INDIVIDUAL completo, em português brasileiro, para o professor responsável pela turma.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ALUNO: ${nomeAluno}
Nível: Basic (A1→A2) | Programa: 16 semanas
${perfilEstatistico}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

DADOS DE DESEMPENHO (extraídos da plataforma Lenglish):
${blocoDesempenho}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ESTRUTURA OBRIGATÓRIA DO RELATÓRIO:

**LISTENING — Compreensão Oral**
Descreva o desempenho do aluno nas atividades de compreensão oral realizadas. Inclua: nível demonstrado, capacidade de identificar informações específicas, reconhecimento de vocabulário em contexto auditivo. Se há dados de acertos, interprete-os pedagogicamente. Cite o conteúdo trabalhado.

**READING — Compreensão Leitora**
Analise o desempenho nas leituras. Inclua: capacidade de localizar informação, inferência, compreensão de vocabulário contextual e habilidade de reflexão escrita (reflection). Cite os textos trabalhados.

**SPEAKING — Produção Oral**
Avalie a habilidade oral com base nas atividades de pronúncia, diálogo e produção livre. Inclua: fluência esperada para o nível, capacidade de interação, uso de expressões-alvo. Se há transcrição, analise-a.

**WRITING — Produção Escrita**
Analise a produção escrita. Inclua: domínio gramatical (especialmente o foco gramatical da semana), organização textual, vocabulário utilizado, atendimento ao mínimo de palavras. Se há amostra de texto, analise-a diretamente.

**SÍNTESE DO PERFIL DE APRENDIZAGEM**
Integre as quatro competências numa visão holística do aluno. Identifique pontos fortes, padrões de dificuldade e ritmo de aprendizagem.

**RECOMENDAÇÕES PEDAGÓGICAS**
Liste 4 a 6 ações concretas e específicas para o professor: atividades complementares, foco de atenção nas próximas semanas, estratégias de intervenção personalizadas para este aluno.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DIRETRIZES:
- Use linguagem técnica mas acessível
- Seja específico: cite conteúdos, gramática e atividades pelo nome
- NÃO use termos genéricos como "o aluno demonstrou bom desempenho" sem fundamento nos dados
- Se os dados forem limitados, baseie a análise no descritor CEFR A1 e no conteúdo trabalhado nas semanas concluídas
- Quando houver "Erros específicos registrados", analise o PADRÃO dos erros (ex: confusão entre tempos verbais, vocabulário específico, falsos cognatos) — não apenas reporte o percentual
- Use os erros específicos para fundamentar recomendações pedagógicas concretas e individualizadas
- Tamanho mínimo: 600 palavras`;

    const https = require('https');
    const bodyData = JSON.stringify({
      model: 'claude-sonnet-4-6',
      max_tokens: 2000,
      messages: [{ role: 'user', content: prompt }]
    });

    const options = {
      hostname: 'api.anthropic.com',
      path: '/v1/messages',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'Content-Length': Buffer.byteLength(bodyData)
      },
      timeout: 60000
    };

    const chunks = [];
    const req2 = https.request(options, (r2) => {
      r2.on('data', c => chunks.push(c));
      r2.on('end', () => {
        try {
          const raw = JSON.parse(Buffer.concat(chunks).toString());
          if (raw.error) {
            console.error('[PED] API error:', JSON.stringify(raw.error));
            return res.status(500).json({ error: 'Erro da API: ' + (raw.error.message || JSON.stringify(raw.error)) });
          }
          const text = (raw.content && raw.content[0] && raw.content[0].text) || '';
          if (!text) {
            console.error('[PED] Texto vazio. stop_reason:', raw.stop_reason, '| usage:', JSON.stringify(raw.usage));
            return res.status(500).json({ error: 'Resposta vazia da IA.' });
          }
          res.json({ analise: text });
        } catch(e) {
          console.error('[PED] Parse:', e.message);
          res.status(500).json({ error: 'Erro ao processar.' });
        }
      });
    });
    req2.on('error', e => { console.error('[PED] Net:', e.message); res.status(500).json({ error: 'Erro de rede.' }); });
    req2.on('timeout', () => { req2.destroy(); res.status(504).json({ error: 'Timeout.' }); });
    req2.write(bodyData);
    req2.end();

  } catch (err) {
    console.error('[PED]', err);
    res.status(500).json({ error: 'Erro interno.' });
  }
});



// GET /master/progresso-geral — resumo de progresso de todos os alunos aprovados (uma só chamada)
app.get('/master/progresso-geral', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         u.id, u.nome, u.sobrenome, u.codigo, u.nivel, u.instituicao,
         u.data_inicio, u.ultimo_acesso,
         COUNT(p.id) FILTER (WHERE p.concluido = true) AS hab_concluidas,
         COUNT(p.id) AS hab_total,
         COUNT(DISTINCT p.semana) FILTER (
           WHERE p.concluido = true AND (
             SELECT COUNT(*) FROM progresso p2
             WHERE p2.usuario_id = u.id AND p2.semana = p.semana AND p2.concluido = true
           ) = 4
         ) AS semanas_completas
       FROM usuarios u
       LEFT JOIN progresso p ON p.usuario_id = u.id
       WHERE u.status_cadastro = 'aprovado'
       GROUP BY u.id
       ORDER BY u.data_inicio DESC`
    );

    const alunos = result.rows.map(r => ({
      id:                parseInt(r.id),
      nome:              r.nome,
      sobrenome:         r.sobrenome,
      codigo:            r.codigo,
      nivel:             r.nivel,
      instituicao:       r.instituicao,
      data_inicio:       r.data_inicio,
      ultimo_acesso:     r.ultimo_acesso,
      hab_concluidas:    parseInt(r.hab_concluidas) || 0,
      hab_total:         parseInt(r.hab_total) || 64,
      semanas_completas: parseInt(r.semanas_completas) || 0,
      percentual:        Math.round((parseInt(r.semanas_completas) || 0) / TOTAL_SEMANAS_PROGRAMA * 100),
    }));

    res.json({ alunos });
  } catch (err) {
    console.error('[PROG-GERAL]', err);
    res.status(500).json({ error: 'Erro ao buscar progresso geral.' });
  }
});


// PATCH /master/aluno/:id/resetar-senha — professor define nova senha para o aluno
app.patch('/master/aluno/:id/resetar-senha', masterMiddleware, async (req, res) => {
  const { senha_nova } = req.body;
  if (!senha_nova || senha_nova.length < 6) {
    return res.status(400).json({ error: 'Senha nova deve ter mínimo 6 caracteres.' });
  }
  try {
    const u = await pool.query(
      'SELECT nome, email, codigo FROM usuarios WHERE id = $1',
      [req.params.id]
    );
    if (u.rows.length === 0) return res.status(404).json({ error: 'Aluno não encontrado.' });

    const novaHash = await bcrypt.hash(senha_nova, 10);
    await pool.query('UPDATE usuarios SET senha_hash = $1 WHERE id = $2', [novaHash, req.params.id]);

    const aluno = u.rows[0];

    // Notificar o aluno por e-mail (best-effort, não bloqueia a resposta)
    if (aluno.email) {
      resend.emails.send({
        from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
        to: aluno.email,
        subject: 'Sua senha foi redefinida — Lenglish',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px">
            <h1 style="color:#0033A0;font-size:28px;margin-bottom:4px">Leng<span style="color:#CC0000">lish</span></h1>
            <p style="color:#78766E;font-size:13px;margin-bottom:24px">English Learning Platform</p>
            <p style="font-size:15px;color:#1C1C1A">Olá, <strong>${aluno.nome}</strong>!</p>
            <p style="font-size:14px;color:#78766E">
              Sua senha de acesso à plataforma foi redefinida pelo professor.
            </p>
            <p style="font-size:13px;color:#78766E;margin-top:12px">
              Use seu código de acesso (<strong style="font-family:monospace">${aluno.codigo}</strong>)
              junto com a nova senha fornecida pelo professor para entrar em
              <a href="https://lenglish.com.br" style="color:#0033A0">lenglish.com.br</a>.
            </p>
            <p style="font-size:12px;color:#B0AEA6;margin-top:24px">
              Se você não esperava esta alteração, contate sua instituição imediatamente.
            </p>
          </div>
        `
      }).catch(err => console.error('Erro email reset senha:', err));
    }

    res.json({ ok: true, message: `Senha de ${aluno.nome} redefinida com sucesso.` });
  } catch (err) {
    console.error('[RESET-SENHA]', err);
    res.status(500).json({ error: 'Erro ao redefinir senha.' });
  }
});


// POST /auth/renovar-token — renova o JWT sem pedir senha novamente
app.post('/auth/renovar-token', authMiddleware, async (req, res) => {
  try {
    const u = await pool.query(
      'SELECT id, nome, sobrenome, codigo, nivel, foto_url, instituicao FROM usuarios WHERE id = $1',
      [req.user.id]
    );
    if (!u.rows.length) return res.status(404).json({ error: 'Usuário não encontrado.' });
    const novoToken = jwt.sign(
      { id: req.user.id, codigo: u.rows[0].codigo, nivel: u.rows[0].nivel },
      process.env.JWT_SECRET,
      { expiresIn: '90d' }
    );
    // Atualizar ultimo_acesso
    await pool.query('UPDATE usuarios SET ultimo_acesso = NOW() WHERE id = $1', [req.user.id]);
    res.json({ token: novoToken, user: u.rows[0] });
  } catch (err) {
    console.error('[RENOVAR-TOKEN]', err);
    res.status(500).json({ error: 'Erro ao renovar token.' });
  }
});


// GET /meu-relatorio — relatório detalhado do próprio aluno
app.get('/meu-relatorio', relatorioLimiter, authMiddleware, async (req, res) => {
  try {
    const uid = req.user.id;

    const u = await pool.query(
      `SELECT id, nome, sobrenome, codigo, nivel, data_inicio, ultimo_acesso
       FROM usuarios WHERE id = $1`, [uid]
    );
    if (!u.rows.length) return res.status(404).json({ error: 'Usuário não encontrado.' });
    if (!u.rows.length) return res.status(404).json({ error: 'Usuário não encontrado.' });

    const prog = await pool.query(
      `SELECT semana, habilidade, concluido, concluido_em
       FROM progresso WHERE usuario_id = $1 ORDER BY semana, habilidade`, [uid]
    );

    const det = await pool.query(
      `SELECT semana, habilidade, respostas
       FROM progresso_detalhe WHERE usuario_id = $1 ORDER BY semana, habilidade`, [uid]
    );

    const SKILLS = ['listening','reading','speaking','writing'];

    function isCorrect(entry) {
      if (entry && typeof entry === 'object' && 'correct' in entry) return entry.correct === true;
      return entry === true || entry === 'correct';
    }

    const semanas = [];
    for (let s = 0; s < 16; s++) {
      const habilidades = {};
      SKILLS.forEach(sk => {
        const row = prog.rows.find(p => parseInt(p.semana) === s && p.habilidade === sk);
        const detRow = det.rows.find(d => parseInt(d.semana) === s && d.habilidade === sk);
        let respostas = {};
        try {
          respostas = detRow?.respostas
            ? (typeof detRow.respostas === 'string' ? JSON.parse(detRow.respostas) : detRow.respostas)
            : {};
        } catch(_) { respostas = {}; }

        // Calcular acertos e montar questões detalhadas
        let acertos = 0, total = 0;
        const questoes = [];

        Object.keys(respostas).forEach(key => {
          const isQ = ['mc_','tf_','grammar_','vocab_'].some(p => key.startsWith(p));
          if (!isQ) return;
          const tipo = key.startsWith('mc_') ? 'Múltipla escolha'
            : key.startsWith('tf_') ? 'Verdadeiro/Falso'
            : key.startsWith('grammar_') ? 'Gramática' : 'Vocabulário';
          const bloco = respostas[key];
          if (!bloco || typeof bloco !== 'object') return;
          Object.keys(bloco).forEach(qi => {
            const entry = bloco[qi];
            total++;
            const ok = isCorrect(entry);
            if (ok) acertos++;
            questoes.push({
              tipo,
              indice: parseInt(qi) + 1,
              correta: ok,
              pergunta: (entry?.question || entry?.sentence || `Questão ${parseInt(qi)+1}`).substring(0,200),
              resposta_aluno: entry?.chosen_text || (ok ? 'Correto' : 'Incorreto'),
              resposta_correta: entry?.correct_text || '',
            });
          });
        });

        habilidades[sk] = {
          concluido: row?.concluido || false,
          concluido_em: row?.concluido_em || null,
          acertos, total,
          pct: total > 0 ? Math.round(acertos / total * 100) : null,
          questoes,
          write_text: respostas.write_text || '',
          speaking_transcript: respostas.speaking_transcript || '',
          reflection: Object.keys(respostas).filter(k => k.startsWith('reflection_'))
            .map(k => respostas[k]).filter(Boolean).join(' ') || '',
          checklist: Object.keys(respostas).filter(k => k.startsWith('checklist_'))
            .flatMap(k => respostas[k] || []),
        };
      });

      const concluidas = SKILLS.filter(sk => habilidades[sk].concluido).length;
      // Incluir todas as semanas que têm conteúdo publicado, ou que o aluno já iniciou
      const temConteudo = (s + 1) <= SEMANAS_PUBLICADAS;
      if (concluidas > 0 || temConteudo) {
        semanas.push({ semana: s + 1, habilidades, concluidas, completa: concluidas === 4 });
      }
    }

    const semanas_completas = semanas.filter(s => s.completa).length;
    const total_hab = semanas.reduce((a, s) => a + s.concluidas, 0);
    let ta = 0, tq = 0;
    semanas.forEach(s => SKILLS.forEach(sk => {
      ta += s.habilidades[sk].acertos;
      tq += s.habilidades[sk].total;
    }));

    const NIVEL = { basic:'Basic (A1→A2)', pre:'Pre-intermediate (A2→B1)',
                    inter:'Intermediate (B1→B2)', adv:'Advanced (B2→C1)' };

    res.json({
      aluno: { ...u.rows[0], nivel_nome: NIVEL[u.rows[0].nivel] || u.rows[0].nivel,
        data_inicio_fmt: u.rows[0].data_inicio
          ? new Date(u.rows[0].data_inicio).toLocaleDateString('pt-BR') : '—',
        ultimo_acesso_fmt: u.rows[0].ultimo_acesso
          ? new Date(u.rows[0].ultimo_acesso).toLocaleString('pt-BR') : '—' },
      semanas,
      resumo: {
        semanas_completas,
        total_semanas: TOTAL_SEMANAS_PROGRAMA,
        percentual: Math.round(semanas_completas / TOTAL_SEMANAS_PROGRAMA * 100),
        habilidades_concluidas: total_hab,
        media_acertos: tq > 0 ? Math.round(ta / tq * 100) : null,
      }
    });
  } catch (err) {
    console.error('[MEU-REL]', err);
    res.status(500).json({ error: 'Erro ao gerar relatório.' });
  }
});

// PATCH /progresso/reabrir — permite o aluno refazer uma habilidade
app.patch('/progresso/reabrir', authMiddleware, async (req, res) => {
  const { semana, habilidade } = req.body;
  if (semana === undefined || !habilidade) {
    return res.status(400).json({ error: 'semana e habilidade obrigatórios.' });
  }
  try {
    // Apenas marcar como não concluído — NÃO apagar respostas
    // O aluno pode continuar de onde parou ou refazer
    // Quando concluir novamente, o UPSERT sobrescreve naturalmente
    await pool.query(
      `UPDATE progresso SET concluido = false, concluido_em = NULL
       WHERE usuario_id = $1 AND semana = $2 AND habilidade = $3`,
      [req.user.id, semana, habilidade]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('[REABRIR]', err);
    res.status(500).json({ error: 'Erro ao reabrir atividade.' });
  }
});


// GET /master/diagnostico-reabrir — identifica alunos com progresso zerado indevidamente
// Critério: tem registro em progresso com concluido=false
//           MAS não tem nenhuma entrada em progresso_detalhe para essa habilidade
//           E a habilidade já deveria estar concluída (tem atividade anterior registrada)
app.get('/master/diagnostico-reabrir', masterMiddleware, async (req, res) => {
  try {
    // Habilidades genuinamente afetadas pelo botão Rever:
    // 1. Estava concluida (temos data concluido_em no histórico) MAS agora concluido=false
    //    OU
    // 2. Tinha respostas em progresso_detalhe MAS agora concluido=false
    // Excluir: semanas que simplesmente nunca foram feitas (sem detalhe E sem histórico)
    const result = await pool.query(`
      SELECT
        u.id,
        u.nome,
        u.sobrenome,
        u.codigo,
        p.semana,
        p.habilidade,
        p.concluido,
        p.concluido_em,
        (pd.respostas IS NOT NULL) AS tem_respostas,
        pd.atualizado_em
      FROM usuarios u
      JOIN progresso p ON p.usuario_id = u.id
      LEFT JOIN progresso_detalhe pd
        ON pd.usuario_id = u.id
        AND pd.semana = p.semana
        AND pd.habilidade = p.habilidade
      WHERE u.status_cadastro = 'aprovado'
        AND p.concluido = false
        AND pd.respostas IS NOT NULL
        -- C3: rascunhos em andamento não são dados zerados
        AND (pd.respostas->>'_draft') IS DISTINCT FROM 'true'
      ORDER BY u.nome, p.semana, p.habilidade
    `);

    // Agrupar por aluno
    const alunos = {};
    result.rows.forEach(row => {
      const key = row.id;
      if (!alunos[key]) {
        alunos[key] = {
          id: row.id,
          nome: row.nome + ' ' + (row.sobrenome || ''),
          codigo: row.codigo,
          habilidades_zeradas: [],
          afetado: false
        };
      }
      // Só marca como afetado se tinha respostas e está não concluído
      alunos[key].habilidades_zeradas.push({
        semana: row.semana,
        habilidade: row.habilidade,
        tem_respostas: row.tem_respostas
      });
      alunos[key].afetado = true;
    });

    // Buscar total de alunos aprovados
    const totalRes = await pool.query(
      "SELECT COUNT(*) FROM usuarios WHERE status_cadastro = 'aprovado'"
    );

    const lista = Object.values(alunos);
    const afetados = lista.filter(a => a.afetado);

    res.json({
      total_alunos: parseInt(totalRes.rows[0].count),
      total_afetados: afetados.length,
      alunos: lista,
      resumo: afetados.map(a => ({
        nome: a.nome,
        codigo: a.codigo,
        zeradas: a.habilidades_zeradas.map(h =>
          'S' + (parseInt(h.semana) + 1) + '/' + h.habilidade
        )
      }))
    });
  } catch (err) {
    console.error('[DIAG-REABRIR]', err);
    res.status(500).json({ error: 'Erro no diagnóstico.' });
  }
});

// POST /master/restaurar-concluido — restaura concluido=true para habilidades afetadas
// Para habilidades onde o aluno claramente concluiu (semanas anteriores completas)
app.post('/master/restaurar-concluido', masterMiddleware, async (req, res) => {
  const { usuario_id, semana, habilidade } = req.body;
  if (!usuario_id || semana === undefined || !habilidade) {
    return res.status(400).json({ error: 'usuario_id, semana e habilidade obrigatórios.' });
  }
  try {
    await pool.query(
      `UPDATE progresso SET concluido = true, concluido_em = NOW()
       WHERE usuario_id = $1 AND semana = $2 AND habilidade = $3`,
      [usuario_id, semana, habilidade]
    );
    res.json({ ok: true, mensagem: 'Habilidade restaurada como concluída.' });
  } catch (err) {
    console.error('[RESTAURAR]', err);
    res.status(500).json({ error: 'Erro ao restaurar.' });
  }
});


// POST /master/restaurar-todos — restaura em massa todas as habilidades afetadas
// Mesma lógica do diagnóstico: concluido=false + tem respostas em progresso_detalhe
app.post('/master/restaurar-todos', masterMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Buscar todas as habilidades afetadas (mesma query do diagnóstico)
    const afetadas = await client.query(`
      SELECT p.usuario_id, p.semana, p.habilidade
      FROM progresso p
      JOIN progresso_detalhe pd
        ON pd.usuario_id = p.usuario_id
        AND pd.semana    = p.semana
        AND pd.habilidade = p.habilidade
      JOIN usuarios u ON u.id = p.usuario_id
      WHERE u.status_cadastro = 'aprovado'
        AND p.concluido = false
        AND pd.respostas IS NOT NULL
        AND (pd.respostas->>'_draft') IS DISTINCT FROM 'true'
    `);

    if (afetadas.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.json({ ok: true, restauradas: 0, mensagem: 'Nenhuma habilidade afetada encontrada.' });
    }

    // Restaurar todas em uma única query com unnest
    const ids   = afetadas.rows.map(r => r.usuario_id);
    const sems  = afetadas.rows.map(r => r.semana);
    const habs  = afetadas.rows.map(r => r.habilidade);

    await client.query(`
      UPDATE progresso p
      SET concluido = true, concluido_em = NOW()
      FROM unnest($1::int[], $2::int[], $3::text[]) AS t(uid, sem, hab)
      WHERE p.usuario_id = t.uid
        AND p.semana     = t.sem
        AND p.habilidade = t.hab
    `, [ids, sems, habs]);

    await client.query('COMMIT');

    // Retornar resumo do que foi restaurado
    const resumo = {};
    afetadas.rows.forEach(r => {
      const k = r.usuario_id;
      if (!resumo[k]) resumo[k] = [];
      resumo[k].push('S' + (parseInt(r.semana) + 1) + '/' + r.habilidade);
    });

    console.log('[RESTAURAR-TODOS] Restauradas:', afetadas.rows.length, 'habilidades em', Object.keys(resumo).length, 'alunos');

    res.json({
      ok: true,
      restauradas: afetadas.rows.length,
      alunos_afetados: Object.keys(resumo).length,
      mensagem: afetadas.rows.length + ' habilidades restauradas em ' + Object.keys(resumo).length + ' aluno(s).'
    });

  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[RESTAURAR-TODOS]', err);
    res.status(500).json({ error: 'Erro ao restaurar. Verifique os logs do servidor.' });
  } finally {
    client.release();
  }
});


// ── DECLARAÇÃO DE VÍNCULO (Lenglish Program × Université du Québec) ──────────
// Gera código único LG-XXXX-XXXX, registra a emissão e permite verificação pública.
const NIVEL_NOMES = { basic:'Basic', pre:'Pre-Intermediate', inter:'Intermediate', adv:'Advanced' };
const MODULO_NOMES = {
  'basico-1':'Básico I', 'basico-2':'Básico II',
  'pre-1':'Pre-Intermediate I', 'pre-2':'Pre-Intermediate II',
  'inter-1':'Intermediate I', 'inter-2':'Intermediate II',
  'adv-1':'Advanced I', 'adv-2':'Advanced II'
};

// POST /master/declaracao/:id — emite (registra) uma declaração para o aluno
app.post('/master/declaracao/:id', masterMiddleware, async (req, res) => {
  try {
    const u = await pool.query(
      'SELECT id, nome, sobrenome, nivel, modulo, instituicao FROM usuarios WHERE id = $1',
      [req.params.id]
    );
    if (!u.rows.length) return res.status(404).json({ error: 'Aluno não encontrado.' });
    const al = u.rows[0];
    const nomeCompleto = (al.nome + ' ' + (al.sobrenome || '')).trim();

    // Gerar código único (retry em caso de colisão)
    let codigo = gerarCodigo();
    for (let tent = 0; tent < 5; tent++) {
      const ex = await pool.query('SELECT 1 FROM declaracoes WHERE codigo = $1', [codigo]);
      if (!ex.rows.length) break;
      codigo = gerarCodigo();
    }

    const ins = await pool.query(
      `INSERT INTO declaracoes (codigo, usuario_id, aluno_nome, nivel, modulo, instituicao)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING codigo, emitido_em`,
      [codigo, al.id, nomeCompleto, al.nivel || null, al.modulo || null, al.instituicao || null]
    );

    console.log('[DECLARACAO] Emitida ' + codigo + ' para ' + nomeCompleto);
    res.json({
      ok: true,
      codigo: ins.rows[0].codigo,
      emitido_em: ins.rows[0].emitido_em,
      aluno_nome: nomeCompleto,
      nivel: al.nivel || null,
      nivel_nome: NIVEL_NOMES[al.nivel] || al.nivel || '—',
      modulo: al.modulo || null,
      modulo_nome: MODULO_NOMES[al.modulo] || al.modulo || '—',
      instituicao: al.instituicao || null
    });
  } catch (err) {
    console.error('[DECLARACAO]', err);
    res.status(500).json({ error: 'Erro ao emitir declaração.' });
  }
});

// GET /publico/verificar/:codigo — verificação pública (SEM auth) da autenticidade
app.get('/publico/verificar/:codigo', async (req, res) => {
  try {
    const codigo = String(req.params.codigo || '').toUpperCase().trim();
    const r = await pool.query(
      `SELECT codigo, aluno_nome, nivel, modulo, instituicao, emitido_em
       FROM declaracoes WHERE codigo = $1`,
      [codigo]
    );
    if (!r.rows.length) {
      const c = await pool.query(
        `SELECT codigo, aluno_nome, curso, carga_horaria, nota_geral, emitido_em
         FROM certificados WHERE codigo = $1`, [codigo]);
      if (c.rows.length) {
        const ce = c.rows[0];
        return res.json({
          ok: true, valido: true, tipo: 'certificado',
          codigo: ce.codigo, aluno_nome: ce.aluno_nome,
          curso: ce.curso || 'Post-Advanced English Course', carga_horaria: ce.carga_horaria,
          nota_geral: ce.nota_geral, instituicao: 'Lenglish Program', emitido_em: ce.emitido_em
        });
      }
      const ic = await pool.query(
        `SELECT codigo, aluno_nome, nome_programa, curso, carga_semanal, prog_inicio, prog_encerramento, criado_em,
                df_periodo, df_escola, df_emitido
         FROM intercambio_inscricoes WHERE codigo = $1`, [codigo]);
      if (ic.rows.length) {
        const e = ic.rows[0];
        return res.json({
          ok: true, valido: true, tipo: 'intercambio',
          codigo: e.codigo, aluno_nome: e.aluno_nome,
          nome_programa: e.nome_programa, curso: e.curso, carga_semanal: e.carga_semanal,
          prog_inicio: e.prog_inicio, prog_encerramento: e.prog_encerramento,
          instituicao: 'Lenglish Program · Intercâmbio Toronto 2027', emitido_em: e.criado_em,
          df: { exists: !!e.df_emitido, periodo: e.df_periodo, escola: e.df_escola, emitido_em: e.df_emitido }
        });
      }
      const vc = await pool.query(
        `SELECT codigo, titulo, a1_nome, a2_nome, a1_valor, a2_valor, desconto, valor_total, moeda, criado_em
         FROM valores_cadastros WHERE codigo = $1`, [codigo]);
      if (vc.rows.length) {
        const v = vc.rows[0];
        const subtotal = +(Number(v.a1_valor) + Number(v.a2_valor)).toFixed(2);
        const descPct = subtotal > 0 ? +((Number(v.desconto) / subtotal) * 100).toFixed(2) : 0;
        const alunos = [v.a1_nome, v.a2_nome].filter(Boolean).join(' + ');
        return res.json({
          ok: true, valido: true, tipo: 'valores',
          codigo: v.codigo, titulo: v.titulo || '—', aluno_nome: alunos,
          moeda: v.moeda || 'BRL', subtotal: subtotal,
          valor_desconto: v.desconto, desconto_pct: descPct, valor_total: v.valor_total,
          instituicao: 'Lenglish Program · CEMIC', emitido_em: v.criado_em
        });
      }
      return res.status(404).json({ ok: false, valido: false, error: 'Documento não encontrado.' });
    }
    const d = r.rows[0];
    res.json({
      ok: true,
      valido: true,
      codigo: d.codigo,
      aluno_nome: d.aluno_nome,
      nivel_nome: NIVEL_NOMES[d.nivel] || d.nivel || '—',
      modulo_nome: MODULO_NOMES[d.modulo] || d.modulo || '—',
      instituicao: d.instituicao || 'Lenglish Program',
      emitido_em: d.emitido_em
    });
  } catch (err) {
    console.error('[VERIFICAR]', err);
    res.status(500).json({ ok: false, error: 'Erro ao verificar documento.' });
  }
});

// ── SNAPSHOTS AUTOMÁTICOS (backup server-side no banco) ─────────────────────
// Captura todo o estado dos alunos em uma linha JSONB. Não depende do browser.
// Usado antes de cada atualização e recuperável a qualquer momento.
async function criarSnapshot(motivo) {
  const usuarios = await pool.query(`
    SELECT id, nome, sobrenome, email, codigo, nivel, modulo, instituicao,
           foto_url, data_nascimento, data_inicio, criado_em,
           whatsapp, email_confirmado, status_cadastro, ultimo_acesso
    FROM usuarios ORDER BY id
  `);
  const progresso = await pool.query(`
    SELECT usuario_id, semana, habilidade, concluido, concluido_em
    FROM progresso ORDER BY usuario_id, semana, habilidade
  `);
  const detalhes = await pool.query(`
    SELECT usuario_id, semana, habilidade, passo, respostas, atualizado_em
    FROM progresso_detalhe ORDER BY usuario_id, semana, habilidade
  `);
  const mensagens = await pool.query(`
    SELECT usuario_id, remetente_tipo, conteudo, lida, criado_em
    FROM mensagens ORDER BY criado_em
  `);

  const dados = {
    usuarios:  usuarios.rows,
    progresso: progresso.rows,
    detalhes:  detalhes.rows,
    mensagens: mensagens.rows
  };
  const totalReg = usuarios.rows.length + progresso.rows.length +
                   detalhes.rows.length + mensagens.rows.length;

  const ins = await pool.query(
    `INSERT INTO snapshots (motivo, total_alunos, total_registros, dados)
     VALUES ($1, $2, $3, $4) RETURNING id, criado_em`,
    [motivo || 'manual', usuarios.rows.length, totalReg, JSON.stringify(dados)]
  );

  // Manter apenas os últimos 30 snapshots (evita crescer o banco sem limite)
  await pool.query(`
    DELETE FROM snapshots
    WHERE id NOT IN (SELECT id FROM snapshots ORDER BY criado_em DESC LIMIT 30)
  `);

  return { id: ins.rows[0].id, criado_em: ins.rows[0].criado_em,
           total_alunos: usuarios.rows.length, total_registros: totalReg };
}

// POST /master/snapshot — cria um snapshot manual (ex: antes de atualizar)
app.post('/master/snapshot', masterMiddleware, async (req, res) => {
  try {
    const motivo = (req.body && req.body.motivo) ? String(req.body.motivo).substring(0,120) : 'manual';
    const r = await criarSnapshot(motivo);
    console.log('[SNAPSHOT] Criado #' + r.id + ' (' + r.total_registros + ' registros) — ' + motivo);
    res.json({ ok: true, ...r });
  } catch (err) {
    console.error('[SNAPSHOT]', err);
    res.status(500).json({ error: 'Erro ao criar snapshot.' });
  }
});

// GET /master/snapshots — lista snapshots (sem os dados, só metadados)
app.get('/master/snapshots', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query(`
      SELECT id, criado_em, motivo, total_alunos, total_registros
      FROM snapshots ORDER BY criado_em DESC
    `);
    res.json({ ok: true, snapshots: r.rows });
  } catch (err) {
    console.error('[SNAPSHOTS]', err);
    res.status(500).json({ error: 'Erro ao listar snapshots.' });
  }
});

// POST /master/snapshot/:id/restaurar — restaura progresso a partir de um snapshot
// Restaura progresso + progresso_detalhe dos alunos existentes. Transação atômica.
app.post('/master/snapshot/:id/restaurar', masterMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const snapRes = await client.query('SELECT dados FROM snapshots WHERE id = $1', [req.params.id]);
    if (!snapRes.rows.length) {
      client.release();
      return res.status(404).json({ error: 'Snapshot não encontrado.' });
    }

    let dados = snapRes.rows[0].dados;
    if (typeof dados === 'string') dados = JSON.parse(dados);
    const { progresso = [], detalhes = [] } = dados;

    // Antes de restaurar, cria um snapshot de segurança do estado ATUAL
    // (para poder desfazer a restauração se necessário)
    await criarSnapshot('auto-antes-de-restaurar-snapshot-' + req.params.id);

    await client.query('BEGIN');

    let restProg = 0, restDet = 0;

    // Restaurar progresso (UPSERT por usuario/semana/habilidade)
    for (const p of progresso) {
      const r = await client.query(
        `INSERT INTO progresso (usuario_id, semana, habilidade, concluido, concluido_em)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (usuario_id, semana, habilidade)
         DO UPDATE SET concluido = $4, concluido_em = $5`,
        [p.usuario_id, p.semana, p.habilidade, p.concluido, p.concluido_em]
      );
      restProg += r.rowCount;
    }

    // Restaurar respostas detalhadas
    for (const d of detalhes) {
      const respostas = typeof d.respostas === 'string' ? d.respostas : JSON.stringify(d.respostas || {});
      const r = await client.query(
        `INSERT INTO progresso_detalhe (usuario_id, semana, habilidade, passo, respostas, atualizado_em)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (usuario_id, semana, habilidade)
         DO UPDATE SET passo = $4, respostas = $5, atualizado_em = $6`,
        [d.usuario_id, d.semana, d.habilidade, d.passo, respostas, d.atualizado_em]
      );
      restDet += r.rowCount;
    }

    await client.query('COMMIT');
    console.log('[RESTAURAR-SNAPSHOT] #' + req.params.id + ' — ' + restProg + ' progresso, ' + restDet + ' detalhes');
    res.json({ ok: true, progresso_restaurado: restProg, detalhes_restaurados: restDet,
               mensagem: 'Restauração concluída. Um snapshot de segurança do estado anterior foi criado automaticamente.' });

  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[RESTAURAR-SNAPSHOT]', err);
    res.status(500).json({ error: 'Erro ao restaurar snapshot. Nenhuma alteração foi feita.' });
  } finally {
    client.release();
  }
});

// GET /master/snapshot/:id — baixa um snapshot completo em JSON
app.get('/master/snapshot/:id', masterMiddleware, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM snapshots WHERE id = $1', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Snapshot não encontrado.' });
    const snap = r.rows[0];
    const filename = 'lenglish-snapshot-' + snap.id + '-' +
      new Date(snap.criado_em).toISOString().substring(0,10) + '.json';
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="' + filename + '"');
    res.send(JSON.stringify(snap, null, 2));
  } catch (err) {
    console.error('[SNAPSHOT-GET]', err);
    res.status(500).json({ error: 'Erro ao baixar snapshot.' });
  }
});

// ── BACKUP ────────────────────────────────────────────────────────────────
// GET /master/backup — exporta dump completo do banco em JSON
app.get('/master/backup', masterMiddleware, async (req, res) => {
  try {
    const agora = new Date().toISOString();

    // 1. Alunos (sem senha_hash)
    const usuarios = await pool.query(`
      SELECT id, nome, sobrenome, email, codigo, nivel, instituicao,
             foto_url, data_nascimento, data_inicio, criado_em,
             whatsapp, email_confirmado, status_cadastro, ultimo_acesso
      FROM usuarios
      ORDER BY id
    `);

    // 2. Progresso (concluído/não concluído)
    const progresso = await pool.query(`
      SELECT p.id, p.usuario_id, u.codigo as usuario_codigo,
             p.semana, p.habilidade, p.concluido, p.concluido_em
      FROM progresso p
      JOIN usuarios u ON u.id = p.usuario_id
      ORDER BY p.usuario_id, p.semana, p.habilidade
    `);

    // 3. Respostas detalhadas
    const detalhes = await pool.query(`
      SELECT pd.id, pd.usuario_id, u.codigo as usuario_codigo,
             pd.semana, pd.habilidade, pd.passo,
             pd.respostas, pd.atualizado_em
      FROM progresso_detalhe pd
      JOIN usuarios u ON u.id = pd.usuario_id
      ORDER BY pd.usuario_id, pd.semana, pd.habilidade
    `);

    // 4. Mensagens
    const mensagens = await pool.query(`
      SELECT m.id, m.usuario_id, u.codigo as usuario_codigo,
             m.remetente_tipo, m.conteudo, m.lida, m.criado_em
      FROM mensagens m
      JOIN usuarios u ON u.id = m.usuario_id
      ORDER BY m.criado_em
    `);

    // Montar resumo
    const resumo = {
      gerado_em: agora,
      versao: '1.0',
      totais: {
        alunos:    usuarios.rows.length,
        progresso: progresso.rows.length,
        detalhes:  detalhes.rows.length,
        mensagens: mensagens.rows.length
      }
    };

    const dump = {
      resumo,
      usuarios:   usuarios.rows,
      progresso:  progresso.rows,
      detalhes:   detalhes.rows,
      mensagens:  mensagens.rows
    };

    const json     = JSON.stringify(dump, null, 2);
    const filename = 'lenglish-backup-' + agora.replace(/[:.]/g,'-').substring(0,19) + '.json';

    console.log('[BACKUP] Exportado:', resumo.totais);

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="' + filename + '"');
    res.send(json);

  } catch (err) {
    console.error('[BACKUP]', err);
    res.status(500).json({ error: 'Erro ao gerar backup. Verifique os logs do servidor.' });
  }
});

// GET /master/backup-csv — exporta progresso dos alunos em CSV (para Excel)
app.get('/master/backup-csv', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        u.nome, u.sobrenome, u.codigo, u.email, u.nivel,
        u.data_inicio, u.ultimo_acesso, u.status_cadastro,
        p.semana, p.habilidade, p.concluido, p.concluido_em,
        pd.respostas->>'_accuracy' as acuracia,
        LENGTH(pd.respostas->>'write_text') as chars_escrita
      FROM usuarios u
      LEFT JOIN progresso p ON p.usuario_id = u.id
      LEFT JOIN progresso_detalhe pd
        ON pd.usuario_id = p.usuario_id
        AND pd.semana = p.semana
        AND pd.habilidade = p.habilidade
      WHERE u.status_cadastro = 'aprovado'
      ORDER BY u.nome, p.semana, p.habilidade
    `);

    const cols = ['nome','sobrenome','codigo','email','nivel',
                  'data_inicio','ultimo_acesso','status_cadastro',
                  'semana','habilidade','concluido','concluido_em',
                  'acuracia','chars_escrita'];

    const header = cols.join(',');
    const rows   = result.rows.map(r =>
      cols.map(c => {
        const v = r[c];
        if(v === null || v === undefined) return '';
        const s = String(v);
        return s.includes(',') || s.includes('"') || s.includes('\n')
          ? '"' + s.replace(/"/g,'""') + '"'
          : s;
      }).join(',')
    );

    const csv      = [header, ...rows].join('\n');
    const agora    = new Date().toISOString().substring(0,10);
    const filename = 'lenglish-progresso-' + agora + '.csv';

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="' + filename + '"');
    res.send('\uFEFF' + csv); // BOM para Excel abrir corretamente

  } catch (err) {
    console.error('[BACKUP-CSV]', err);
    res.status(500).json({ error: 'Erro ao gerar CSV. Verifique os logs do servidor.' });
  }
});

// Rota de versão — confirma qual código está rodando
app.get('/version', (req, res) => {
  res.json({
    version: '4.4',
    semanas_publicadas: SEMANAS_PUBLICADAS,
    features: [
      'authFetch-token-renovavel',
      'sync-resiliente-com-fila-pendencias',
      'rascunhos-persistentes-multi-device',
      'desbloqueio-por-data',
      'relatorio-percentual-dinamico',
      'backup-json-csv',
      'rate-limit-por-aluno',
      'calendario-resync',
      'certificado-aluno',
      'intercambio-credenciamento',
      'rate-limit-ipv6-fix',
      'speaking-whisper-fallback',
      'cadastro-valores',
      'entrevista-intercambio'
    ],
    timestamp: new Date().toISOString()
  });
});

// POST /auth/recuperar-codigo — envia o código do aluno por email
app.post('/auth/recuperar-codigo', otpLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'E-mail inválido.' });
  }
  try {
    const result = await pool.query(
      'SELECT nome, codigo FROM usuarios WHERE email = $1',
      [email]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'E-mail não encontrado.' });
    }
    const { nome, codigo } = result.rows[0];
    await resend.emails.send({
      from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
      to: email,
      subject: 'Seu código de acesso Lenglish',
      html: `
        <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px">
          <h1 style="color:#0033A0;font-size:28px;margin-bottom:4px">Leng<span style="color:#CC0000">lish</span></h1>
          <p style="color:#78766E;font-size:13px;margin-bottom:24px">English Learning Platform</p>
          <p style="font-size:15px;color:#1C1C1A">Olá, <strong>${nome}</strong>!</p>
          <p style="font-size:14px;color:#78766E">Seu código de acesso é:</p>
          <div style="font-size:28px;font-weight:900;letter-spacing:4px;color:#0033A0;background:#E8EEFA;border-radius:8px;padding:16px 24px;display:inline-block;font-family:monospace;margin:12px 0">${codigo}</div>
          <p style="font-size:13px;color:#78766E;margin-top:16px">Use este código junto com sua senha para acessar a plataforma em <a href="https://lenglish.com.br" style="color:#0033A0">lenglish.com.br</a>.</p>
        </div>
      `
    });
    res.json({ ok: true });
  } catch (err) {
    console.error('Erro recuperar código:', err);
    res.status(500).json({ error: 'Erro ao enviar e-mail.' });
  }
});


// ═══════════════════════════════════════════════════════
// MASTER — Gestão de cadastros
// ═══════════════════════════════════════════════════════

// GET /master/cadastros — listar todos (com filtro por status)
app.get('/master/cadastros', masterMiddleware, async (req, res) => {
  const { status } = req.query;
  try {
    const params = status ? [status] : [];
    const where  = status ? 'WHERE status_cadastro = $1' : '';
    const result = await pool.query(
      `SELECT id, nome, sobrenome, email, codigo, nivel, whatsapp,
              cpf, data_nascimento,
              instituicao, status_cadastro, criado_em, ultimo_acesso, turma
       FROM usuarios
       ${where}
       ORDER BY criado_em DESC`,
      params
    );
    res.json({ usuarios: result.rows });
  } catch (err) {
    console.error('Erro listar cadastros:', err);
    res.status(500).json({ error: 'Erro ao listar cadastros.' });
  }
});

// PATCH /master/cadastros/:id/aprovar
app.patch('/master/cadastros/:id/aprovar', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE usuarios SET status_cadastro = 'aprovado'
       WHERE id = $1 RETURNING nome, sobrenome, email, codigo`,
      [req.params.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Usuário não encontrado.' });
    }
    const u = result.rows[0];
    // Enviar email de aprovação
    try {
      await resend.emails.send({
        from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
        to: u.email,
        subject: 'Cadastro aprovado — Lenglish',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px">
            <h1 style="color:#0033A0;font-size:28px;margin-bottom:4px">Leng<span style="color:#CC0000">lish</span></h1>
            <p style="color:#78766E;font-size:13px;margin-bottom:24px">English Learning Platform</p>
            <p style="font-size:15px;color:#1C1C1A">Olá, <strong>${u.nome}</strong>!</p>
            <p style="font-size:14px;color:#78766E;margin-bottom:16px">
              Seu cadastro foi <strong style="color:#1A7A3C">aprovado</strong>! 
              Você já pode acessar a plataforma.
            </p>
            <div style="background:#E8EEFA;border-radius:8px;padding:16px 24px;margin:16px 0">
              <p style="font-size:12px;color:#78766E;margin-bottom:4px">Seu código de acesso:</p>
              <p style="font-size:24px;font-weight:900;color:#0033A0;font-family:monospace;letter-spacing:4px">${u.codigo}</p>
            </div>
            <p style="font-size:13px;color:#78766E">
              Acesse em <a href="https://lenglish.com.br" style="color:#0033A0">lenglish.com.br</a>
              e faça login com seu código e senha.
            </p>
            <p style="font-size:12px;color:#B0AEA6;margin-top:24px">
              As atividades começam em 1° de junho de 2026.
            </p>
          </div>
        `
      });
    } catch (emailErr) {
      console.error('Erro email aprovação:', emailErr);
    }
    res.json({ ok: true, message: `${u.nome} aprovado com sucesso.` });
  } catch (err) {
    console.error('Erro aprovar:', err);
    res.status(500).json({ error: 'Erro ao aprovar cadastro.' });
  }
});

// PATCH /master/cadastros/:id/rejeitar
app.patch('/master/cadastros/:id/rejeitar', masterMiddleware, async (req, res) => {
  const { motivo } = req.body;
  try {
    const result = await pool.query(
      `UPDATE usuarios SET status_cadastro = 'rejeitado'
       WHERE id = $1 RETURNING nome, sobrenome, email, codigo`,
      [req.params.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Usuário não encontrado.' });
    }
    const u = result.rows[0];
    try {
      await resend.emails.send({
        from: process.env.RESEND_FROM_EMAIL || 'noreply@lenglish.com.br',
        to: u.email,
        subject: 'Cadastro não aprovado — Lenglish',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px">
            <h1 style="color:#0033A0;font-size:28px;margin-bottom:4px">Leng<span style="color:#CC0000">lish</span></h1>
            <p style="color:#78766E;font-size:13px;margin-bottom:24px">English Learning Platform</p>
            <p style="font-size:15px;color:#1C1C1A">Olá, <strong>${u.nome}</strong>!</p>
            <p style="font-size:14px;color:#78766E;margin-bottom:16px">
              Infelizmente seu cadastro <strong style="color:#CC0000">não foi aprovado</strong> no momento.
              ${motivo ? `<br><br><em>${motivo}</em>` : ''}
            </p>
            <p style="font-size:13px;color:#78766E">
              Em caso de dúvidas, entre em contato com sua instituição.
            </p>
          </div>
        `
      });
    } catch (emailErr) {
      console.error('Erro email rejeição:', emailErr);
    }
    res.json({ ok: true, message: `${u.nome} rejeitado.` });
  } catch (err) {
    console.error('Erro rejeitar:', err);
    res.status(500).json({ error: 'Erro ao rejeitar cadastro.' });
  }
});

// PATCH /master/cadastros/:id/turma — corrigir a turma do aluno (1, 2, 3…)
app.patch('/master/cadastros/:id/turma', masterMiddleware, async (req, res) => {
  try {
    const turma = Number((req.body || {}).turma);
    if (!TURMA_DATAS[turma]) return res.status(400).json({ error: 'Turma inválida.' });
    // Turma 1 (legado) volta a NULL; as demais guardam o próprio número. Cada turma ancora na sua data-base.
    const novaTurma = turma === 1 ? null : turma;
    const novaData  = TURMA_DATAS[turma] || '2026-06-02';
    const r = await pool.query(
      `UPDATE usuarios SET turma = $1, data_inicio = $2
       WHERE id = $3 RETURNING id, nome, sobrenome, turma, data_inicio`,
      [novaTurma, novaData, req.params.id]
    );
    if (!r.rows.length) return res.status(404).json({ error: 'Aluno não encontrado.' });
    res.json({ ok: true, usuario: r.rows[0] });
  } catch (err) {
    console.error('Erro corrigir turma:', err);
    res.status(500).json({ error: 'Erro ao atualizar turma.' });
  }
});


// ═══════════════════════════════════════════════════════
// TTS — Text-to-Speech via OpenAI
// ═══════════════════════════════════════════════════════
// Rota de teste TTS — sem auth, apenas para validar chave OpenAI
app.get('/tts-test', masterMiddleware, async (req, res) => {
  if (!process.env.OPENAI_API_KEY) {
    return res.json({ ok: false, error: 'OPENAI_API_KEY não configurada' });
  }
  const https = require('https');
  const body = JSON.stringify({ model:'tts-1', input:'Hello!', voice:'nova', response_format:'mp3' });
  const options = {
    hostname: 'api.openai.com',
    path: '/v1/audio/speech',
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.OPENAI_API_KEY}`,
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    },
  };
  const req2 = https.request(options, (r) => {
    let data = [];
    r.on('data', chunk => data.push(chunk));
    r.on('end', () => {
      if(r.statusCode === 200){
        res.json({ ok: true, status: r.statusCode, bytes: Buffer.concat(data).length });
      } else {
        res.json({ ok: false, status: r.statusCode, body: Buffer.concat(data).toString().substring(0,200) });
      }
    });
  });
  req2.on('error', e => res.json({ ok: false, error: e.message }));
  req2.write(body);
  req2.end();
});

app.post('/tts', ttsLimiter, authMiddleware, async (req, res) => {
  const { text, voice = 'nova' } = req.body;
  if (!text || !text.trim()) {
    return res.status(400).json({ error: 'Texto obrigatório.' });
  }
  if (text.length > 4096) {
    return res.status(400).json({ error: 'Texto muito longo.' });
  }
  if (!process.env.OPENAI_API_KEY) {
    return res.status(500).json({ error: 'TTS não configurado.' });
  }

  console.log('[TTS] Iniciando, texto:', text.trim().substring(0, 50));

  // Usar https nativo do Node (sempre disponível, sem fetch)
  const https = require('https');
  const bodyData = JSON.stringify({
    model: 'tts-1',
    input: text.trim(),
    voice: voice || 'nova',
    response_format: 'mp3',
  });

  const options = {
    hostname: 'api.openai.com',
    path: '/v1/audio/speech',
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${process.env.OPENAI_API_KEY}`,
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(bodyData),
    },
    timeout: 30000,
  };

  const chunks = [];
  const request = https.request(options, (response) => {
    console.log('[TTS] OpenAI status:', response.statusCode);
    response.on('data', chunk => chunks.push(chunk));
    response.on('end', () => {
      const buffer = Buffer.concat(chunks);
      if (response.statusCode === 200) {
        res.set({
          'Content-Type': 'audio/mpeg',
          'Content-Length': buffer.length,
          'Cache-Control': 'public, max-age=86400',
        });
        res.send(buffer);
      } else {
        const errText = buffer.toString();
        console.error('[TTS] OpenAI erro:', response.statusCode, errText.substring(0, 200));
        let errMsg = 'Erro ao gerar áudio.';
        try { errMsg = JSON.parse(errText)?.error?.message || errMsg; } catch(_) {}
        res.status(502).json({ error: errMsg, openai_status: response.statusCode });
      }
    });
  });

  request.on('error', (err) => {
    console.error('[TTS] Erro de rede:', err.message);
    res.status(500).json({ error: 'Erro ao gerar áudio. Tente novamente.' });
  });

  request.on('timeout', () => {
    console.error('[TTS] Timeout na chamada OpenAI');
    request.destroy();
    res.status(504).json({ error: 'Timeout ao gerar áudio. Tente novamente.' });
  });

  request.write(bodyData);
  request.end();
});

// ═══════════════════════════════════════════════════════
// MENSAGENS — Canal aluno ↔ professor
// ═══════════════════════════════════════════════════════

// GET /mensagens — listar mensagens do aluno
app.get('/mensagens', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT m.id, m.remetente_tipo, m.conteudo, m.lida, m.criado_em,
              u.nome AS nome_remetente, u.codigo AS codigo_remetente
       FROM mensagens m
       LEFT JOIN usuarios u ON m.remetente_id = u.id
       WHERE m.usuario_id = $1
       ORDER BY m.criado_em ASC`,
      [req.user.id]
    );
    res.json({ mensagens: result.rows });
  } catch (err) {
    console.error('Erro mensagens:', err);
    res.status(500).json({ error: 'Erro ao carregar mensagens.' });
  }
});

// POST /mensagens — aluno envia mensagem
app.post('/mensagens', authMiddleware, async (req, res) => {
  const { conteudo } = req.body;
  if (!conteudo || !conteudo.trim()) {
    return res.status(400).json({ error: 'Mensagem vazia.' });
  }
  if (conteudo.length > 1000) {
    return res.status(400).json({ error: 'Mensagem muito longa (máx. 1000 caracteres).' });
  }
  try {
    await pool.query(
      `INSERT INTO mensagens (usuario_id, remetente_id, remetente_tipo, conteudo)
       VALUES ($1, $1, 'aluno', $2)`,
      [req.user.id, conteudo.trim()]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Erro enviar mensagem:', err);
    res.status(500).json({ error: 'Erro ao enviar mensagem.' });
  }
});

// POST /mensagens/professor — professor responde (requer master token)
app.post('/mensagens/professor', masterMiddleware, async (req, res) => {
  const { usuario_id, conteudo } = req.body;
  if (!usuario_id || !conteudo || !conteudo.trim()) {
    return res.status(400).json({ error: 'usuario_id e conteudo são obrigatórios.' });
  }
  try {
    await pool.query(
      `INSERT INTO mensagens (usuario_id, remetente_id, remetente_tipo, conteudo)
       VALUES ($1, NULL, 'professor', $2)`,
      [usuario_id, conteudo.trim()]
    );
    // Marcar todas as mensagens do aluno como lidas pelo professor
    await pool.query(
      `UPDATE mensagens SET lida = true
       WHERE usuario_id = $1 AND remetente_tipo = 'aluno' AND lida = false`,
      [usuario_id]
    );
    res.json({ ok: true });
  } catch (err) {
    console.error('Erro resposta professor:', err);
    res.status(500).json({ error: 'Erro ao enviar resposta.' });
  }
});

// GET /mensagens/nao-lidas — contagem de msgs não lidas do aluno
app.get('/mensagens/nao-lidas', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT COUNT(*) AS total FROM mensagens
       WHERE usuario_id = $1 AND remetente_tipo = 'professor' AND lida = false`,
      [req.user.id]
    );
    res.json({ total: parseInt(result.rows[0].total) });
  } catch (err) {
    res.status(500).json({ error: 'Erro.' });
  }
});

// PATCH /mensagens/marcar-lidas — aluno marca msgs do professor como lidas
app.patch('/mensagens/marcar-lidas', authMiddleware, async (req, res) => {
  try {
    await pool.query(
      `UPDATE mensagens SET lida = true
       WHERE usuario_id = $1 AND remetente_tipo = 'professor' AND lida = false`,
      [req.user.id]
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'Erro.' });
  }
});

// GET /master/mensagens — professor vê todas as conversas
app.get('/master/mensagens', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.nome, u.sobrenome, u.codigo, u.nivel,
              COUNT(m.id) FILTER (WHERE m.remetente_tipo='aluno' AND m.lida=false) AS nao_lidas,
              MAX(m.criado_em) AS ultima_msg
       FROM usuarios u
       LEFT JOIN mensagens m ON m.usuario_id = u.id
       GROUP BY u.id
       HAVING COUNT(m.id) > 0
       ORDER BY nao_lidas DESC, ultima_msg DESC`
    );
    res.json({ alunos: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Erro.' });
  }
});

// GET /master/mensagens/:usuario_id — professor vê conversa com aluno
app.get('/master/mensagens/:usuario_id', masterMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, remetente_tipo, conteudo, lida, criado_em
       FROM mensagens WHERE usuario_id = $1 ORDER BY criado_em ASC`,
      [req.params.usuario_id]
    );
    res.json({ mensagens: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Erro.' });
  }
});

  

}).catch(err => {
  // NÃO derrubar o servidor. As rotas que não dependem da migração (como
  // /auth/login, /health, /version) já foram registradas antes deste bloco
  // e devem continuar respondendo. Se matarmos o processo aqui, o Railway
  // entra em loop de restart e NADA responde (404 + CORS ausente).
  console.error('❌ Erro ao inicializar banco (servidor continua no ar):', err);
});
