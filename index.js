// ============================================================
// SISTEMA DE GESTÃO ESCOLAR CEMIC — Backend v3.80 (Contas a Receber: editar vencimento/valor + filtro por tipo de conta; baixa da Taxa da Plataforma recortada por semestre; … + Justificativa de Faltas: Portal dos Pais -> Pedagógico -> chamada)
// Banco + Autenticação com perfis + Configurações + CRUDs
// Stack: Node.js/Express + PostgreSQL (Railway)
// ============================================================

const express = require('express');
const path = require('path');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
// helmet é opcional: se o pacote não estiver instalado em produção, o servidor NÃO cai.
let helmet = null;
try { helmet = require('helmet'); }
catch (e) { console.warn('[helmet] pacote não instalado — seguindo sem ele. Para ativar: npm install helmet --save'); }

const app = express();
app.set('trust proxy', 1);
// CORS explícito: reflete a origem (permissivo como antes) e trata o preflight OPTIONS em qualquer rota.
const corsOptions = {
  origin: (origin, cb) => cb(null, true),   // reflete qualquer origem (educemic.com.br, www, netlify…)
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: false,
  optionsSuccessStatus: 204
};
app.use(cors(corsOptions));
app.options('*', cors(corsOptions));   // garante resposta ao preflight em todas as rotas
// helmet com configuração permissiva (não quebra CORS nem o SPA); só liga se o pacote existir.
if (helmet) app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginResourcePolicy: false,
  crossOriginOpenerPolicy: false,
  crossOriginEmbedderPolicy: false,
  frameguard: false
}));
app.use(express.json({ limit: '12mb' }));

// ---------- Variáveis de ambiente obrigatórias ----------
const { DATABASE_URL, JWT_SECRET } = process.env;
if (!DATABASE_URL) { console.error('ERRO: DATABASE_URL não definida.'); process.exit(1); }
if (!JWT_SECRET) { console.error('ERRO: JWT_SECRET não definida.'); process.exit(1); }

const MASTER_CPF = process.env.MASTER_CPF || '00000000000';
const MASTER_SENHA = process.env.MASTER_SENHA || null; // se ausente, master só é criado se já houver senha definida

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 25,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  statement_timeout: 30000
});

// ============================================================
// 1. CRIAÇÃO DO BANCO (idempotente — CREATE IF NOT EXISTS)
// ============================================================
async function initDB() {
  const ddl = `
  -- ---------- Configurações e autenticação ----------
  CREATE TABLE IF NOT EXISTS configuracoes (
    id SERIAL PRIMARY KEY,
    chave TEXT UNIQUE NOT NULL,
    valor JSONB NOT NULL,
    descricao TEXT,
    atualizado_em TIMESTAMP DEFAULT NOW(),
    atualizado_por INTEGER
  );

  CREATE TABLE IF NOT EXISTS usuarios (
    id SERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    cpf TEXT UNIQUE NOT NULL,
    email TEXT,
    whatsapp TEXT,
    senha_hash TEXT NOT NULL,
    data_nascimento DATE,
    perfil TEXT NOT NULL CHECK (perfil IN ('master','secretaria','professor','aluno','responsavel')),
    referencia_id INTEGER,
    status TEXT NOT NULL DEFAULT 'ativo' CHECK (status IN ('ativo','inativo')),
    senha_provisoria BOOLEAN DEFAULT FALSE,
    criado_em TIMESTAMP DEFAULT NOW(),
    ultimo_acesso TIMESTAMP
  );

  -- ---------- Pessoas ----------
  CREATE TABLE IF NOT EXISTS alunos (
    id SERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    data_nascimento DATE,
    email TEXT,
    cpf TEXT UNIQUE,
    whatsapp TEXT,
    status TEXT NOT NULL DEFAULT 'ativo' CHECK (status IN ('ativo','inativo')),
    modalidade TEXT NOT NULL DEFAULT 'pagante' CHECK (modalidade IN ('pagante','pagante_parcial','bolsista','bolsista_iema','desconto_especial')),
    desconto_percentual NUMERIC(5,2) NOT NULL DEFAULT 0,
    data_cadastro DATE DEFAULT CURRENT_DATE,
    observacoes TEXT
  );

  CREATE TABLE IF NOT EXISTS responsaveis (
    id SERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    cpf TEXT UNIQUE NOT NULL,
    email TEXT,
    whatsapp TEXT
  );

  CREATE TABLE IF NOT EXISTS aluno_responsavel (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    responsavel_id INTEGER NOT NULL REFERENCES responsaveis(id) ON DELETE CASCADE,
    parentesco TEXT,
    responsavel_financeiro BOOLEAN DEFAULT FALSE,
    UNIQUE(aluno_id, responsavel_id)
  );

  CREATE TABLE IF NOT EXISTS professores (
    id SERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    email TEXT,
    formacao TEXT,
    whatsapp TEXT,
    data_nascimento DATE,
    status TEXT NOT NULL DEFAULT 'ativo' CHECK (status IN ('ativo','inativo'))
  );

  -- ---------- Acadêmico ----------
  CREATE TABLE IF NOT EXISTS cursos (
    id SERIAL PRIMARY KEY,
    nome TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'ativo' CHECK (status IN ('ativo','inativo'))
  );

  CREATE TABLE IF NOT EXISTS niveis (
    id SERIAL PRIMARY KEY,
    curso_id INTEGER NOT NULL REFERENCES cursos(id),
    nome TEXT NOT NULL,
    ordem INTEGER NOT NULL DEFAULT 1,
    carga_horaria INTEGER,
    UNIQUE(curso_id, nome)
  );

  CREATE TABLE IF NOT EXISTS turmas (
    id SERIAL PRIMARY KEY,
    nivel_id INTEGER NOT NULL REFERENCES niveis(id),
    nome TEXT NOT NULL,
    semestre TEXT NOT NULL,
    turno TEXT,
    horario TEXT,
    professor_id INTEGER REFERENCES professores(id),
    capacidade INTEGER NOT NULL DEFAULT 15,
    status TEXT NOT NULL DEFAULT 'em_formacao' CHECK (status IN ('em_formacao','em_andamento','encerrada')),
    UNIQUE(nome, semestre)
  );

  CREATE TABLE IF NOT EXISTS matriculas (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id),
    turma_id INTEGER NOT NULL REFERENCES turmas(id),
    data_matricula DATE DEFAULT CURRENT_DATE,
    valor_mensalidade NUMERIC(10,2) NOT NULL DEFAULT 0,
    desconto_aplicado NUMERIC(5,2) NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ativa' CHECK (status IN ('ativa','trancada','cancelada','concluida')),
    resultado TEXT CHECK (resultado IN ('aprovado','reprovado')),
    media_final NUMERIC(5,2),
    frequencia_final NUMERIC(5,2)
  );

  CREATE TABLE IF NOT EXISTS avaliacoes (
    id SERIAL PRIMARY KEY,
    turma_id INTEGER NOT NULL REFERENCES turmas(id) ON DELETE CASCADE,
    nome TEXT NOT NULL,
    peso NUMERIC(5,2) NOT NULL DEFAULT 1,
    data DATE
  );

  CREATE TABLE IF NOT EXISTS notas (
    id SERIAL PRIMARY KEY,
    avaliacao_id INTEGER NOT NULL REFERENCES avaliacoes(id) ON DELETE CASCADE,
    matricula_id INTEGER NOT NULL REFERENCES matriculas(id) ON DELETE CASCADE,
    nota NUMERIC(5,2) NOT NULL,
    lancada_por INTEGER REFERENCES usuarios(id),
    lancada_em TIMESTAMP DEFAULT NOW(),
    UNIQUE(avaliacao_id, matricula_id)
  );

  CREATE TABLE IF NOT EXISTS aulas (
    id SERIAL PRIMARY KEY,
    turma_id INTEGER NOT NULL REFERENCES turmas(id) ON DELETE CASCADE,
    data DATE NOT NULL,
    conteudo TEXT
  );

  CREATE TABLE IF NOT EXISTS frequencias (
    id SERIAL PRIMARY KEY,
    aula_id INTEGER NOT NULL REFERENCES aulas(id) ON DELETE CASCADE,
    matricula_id INTEGER NOT NULL REFERENCES matriculas(id) ON DELETE CASCADE,
    presente BOOLEAN NOT NULL DEFAULT TRUE,
    justificativa TEXT,
    UNIQUE(aula_id, matricula_id)
  );

  -- ---------- Financeiro ----------
  CREATE TABLE IF NOT EXISTS fornecedores (
    id SERIAL PRIMARY KEY,
    nome TEXT NOT NULL,
    cpf_cnpj TEXT,
    email TEXT,
    whatsapp TEXT,
    categoria TEXT,
    observacoes TEXT,
    status TEXT NOT NULL DEFAULT 'ativo' CHECK (status IN ('ativo','inativo'))
  );

  CREATE TABLE IF NOT EXISTS contas_pagar (
    id SERIAL PRIMARY KEY,
    fornecedor_id INTEGER REFERENCES fornecedores(id),
    descricao TEXT NOT NULL,
    categoria TEXT,
    valor NUMERIC(10,2) NOT NULL,
    vencimento DATE NOT NULL,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','paga','atrasada','cancelada')),
    data_pagamento DATE,
    forma_pagamento TEXT,
    comprovante_url TEXT,
    criado_por INTEGER REFERENCES usuarios(id),
    criado_em TIMESTAMP DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS contas_receber (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id),
    matricula_id INTEGER REFERENCES matriculas(id),
    descricao TEXT NOT NULL,
    competencia TEXT,
    valor_original NUMERIC(10,2) NOT NULL,
    desconto NUMERIC(10,2) NOT NULL DEFAULT 0,
    valor_final NUMERIC(10,2) NOT NULL,
    vencimento DATE NOT NULL,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','paga','atrasada','cancelada')),
    data_pagamento DATE,
    forma_pagamento TEXT,
    recebido_por INTEGER REFERENCES usuarios(id),
    criado_em TIMESTAMP DEFAULT NOW()
  );

  -- ---------- Comunicação ----------
  CREATE TABLE IF NOT EXISTS avisos (
    id SERIAL PRIMARY KEY,
    autor_id INTEGER REFERENCES usuarios(id),
    escopo TEXT NOT NULL DEFAULT 'geral' CHECK (escopo IN ('geral','turma','aluno')),
    turma_id INTEGER REFERENCES turmas(id) ON DELETE CASCADE,
    aluno_id INTEGER REFERENCES alunos(id) ON DELETE CASCADE,
    titulo TEXT NOT NULL,
    mensagem TEXT NOT NULL,
    criado_em TIMESTAMP DEFAULT NOW()
  );
  `;
  await pool.query(ddl);
  // Migrações (idempotentes): desconto em R$ e pontualidade
  await pool.query(`ALTER TABLE alunos ADD COLUMN IF NOT EXISTS desconto_valor NUMERIC(10,2) NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE matriculas ALTER COLUMN desconto_aplicado TYPE NUMERIC(10,2)`);
  await pool.query(`ALTER TABLE contas_receber ADD COLUMN IF NOT EXISTS desconto_pontualidade NUMERIC(10,2) NOT NULL DEFAULT 0`);

  // ---------- Migrações — Módulo Financeiro v3.9 ----------
  // Código de identificação por entidade (determinístico a partir do id) + backfill dos existentes
  await pool.query(`ALTER TABLE alunos       ADD COLUMN IF NOT EXISTS codigo TEXT`);
  await pool.query(`ALTER TABLE professores  ADD COLUMN IF NOT EXISTS codigo TEXT`);
  await pool.query(`ALTER TABLE usuarios     ADD COLUMN IF NOT EXISTS codigo TEXT`);
  await pool.query(`ALTER TABLE fornecedores ADD COLUMN IF NOT EXISTS codigo TEXT`);
  await pool.query(`UPDATE alunos       SET codigo = 'ALU-' || lpad(id::text, 4, '0') WHERE codigo IS NULL`);
  await pool.query(`UPDATE professores  SET codigo = 'PRF-' || lpad(id::text, 4, '0') WHERE codigo IS NULL`);
  await pool.query(`UPDATE usuarios     SET codigo = 'USR-' || lpad(id::text, 4, '0') WHERE codigo IS NULL`);
  await pool.query(`UPDATE fornecedores SET codigo = 'FRN-' || lpad(id::text, 4, '0') WHERE codigo IS NULL`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_alunos_codigo       ON alunos(codigo)`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_professores_codigo  ON professores(codigo)`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_usuarios_codigo     ON usuarios(codigo)`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_fornecedores_codigo ON fornecedores(codigo)`);

  // Contas a Receber: documento, juros, valor recebido e cliente livre; aluno_id passa a ser opcional (avulsa)
  await pool.query(`ALTER TABLE contas_receber ADD COLUMN IF NOT EXISTS numero_documento TEXT`);
  await pool.query(`ALTER TABLE contas_receber ADD COLUMN IF NOT EXISTS juros NUMERIC(10,2) NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE contas_receber ADD COLUMN IF NOT EXISTS valor_recebido NUMERIC(10,2)`);
  await pool.query(`ALTER TABLE contas_receber ADD COLUMN IF NOT EXISTS cliente_nome TEXT`);
  await pool.query(`ALTER TABLE contas_receber ALTER COLUMN aluno_id DROP NOT NULL`);
  await pool.query(`UPDATE contas_receber SET numero_documento = 'CR-' || to_char(COALESCE(criado_em, NOW()), 'YYYY') || '-' || lpad(id::text, 6, '0') WHERE numero_documento IS NULL`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_contas_receber_documento ON contas_receber(numero_documento)`);

  // Geração automática de código/documento em novas inserções.
  // AFTER INSERT + UPDATE: o NEW.id é garantido nesse ponto, sem depender da ordem
  // de avaliação de DEFAULT em BEFORE INSERT — abordagem à prova de falhas.
  await pool.query(`CREATE OR REPLACE FUNCTION gera_codigo() RETURNS trigger AS $func$
    BEGIN
      IF NEW.codigo IS NULL THEN
        EXECUTE format('UPDATE %I SET codigo = $1 WHERE id = $2', TG_TABLE_NAME)
          USING TG_ARGV[0] || lpad(NEW.id::text, 4, '0'), NEW.id;
      END IF;
      RETURN NULL;
    END; $func$ LANGUAGE plpgsql`);
  await pool.query(`CREATE OR REPLACE FUNCTION gera_documento_cr() RETURNS trigger AS $func$
    BEGIN
      IF NEW.numero_documento IS NULL THEN
        UPDATE contas_receber
          SET numero_documento = 'CR-' || to_char(COALESCE(NEW.criado_em, NOW()), 'YYYY') || '-' || lpad(NEW.id::text, 6, '0')
          WHERE id = NEW.id;
      END IF;
      RETURN NULL;
    END; $func$ LANGUAGE plpgsql`);
  for (const [tab, pref] of [['alunos', 'ALU-'], ['professores', 'PRF-'], ['usuarios', 'USR-'], ['fornecedores', 'FRN-']]) {
    await pool.query(`DROP TRIGGER IF EXISTS trg_codigo_${tab} ON ${tab}`);
    await pool.query(`CREATE TRIGGER trg_codigo_${tab} AFTER INSERT ON ${tab} FOR EACH ROW EXECUTE FUNCTION gera_codigo('${pref}')`);
  }
  await pool.query(`DROP TRIGGER IF EXISTS trg_documento_cr ON contas_receber`);
  await pool.query(`CREATE TRIGGER trg_documento_cr AFTER INSERT ON contas_receber FOR EACH ROW EXECUTE FUNCTION gera_documento_cr()`);

  // ---------- Portal dos Pais — Pré-inscrições (v3.10) ----------
  await pool.query(`CREATE TABLE IF NOT EXISTS pre_inscricoes (
    id SERIAL PRIMARY KEY,
    protocolo TEXT,
    aluno_nome TEXT NOT NULL,
    aluno_data_nascimento DATE,
    aluno_cpf TEXT,
    programa TEXT,
    turno TEXT,
    responsavel_nome TEXT NOT NULL,
    responsavel_cpf TEXT,
    responsavel_whatsapp TEXT,
    responsavel_email TEXT,
    parentesco TEXT,
    valor_taxa NUMERIC(10,2) NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'aguardando_pagamento'
      CHECK (status IN ('aguardando_pagamento','pago','cancelada','efetivada')),
    mp_payment_id TEXT,
    pix_qr TEXT,
    pix_copia_cola TEXT,
    aluno_id INTEGER REFERENCES alunos(id),
    matricula_id INTEGER REFERENCES matriculas(id),
    observacoes TEXT,
    criado_em TIMESTAMPTZ DEFAULT NOW(),
    pago_em TIMESTAMPTZ
  )`);
  await pool.query(`ALTER TABLE pre_inscricoes ADD COLUMN IF NOT EXISTS semestre TEXT`);
  await pool.query(`ALTER TABLE pre_inscricoes ADD COLUMN IF NOT EXISTS tipo TEXT NOT NULL DEFAULT 'pre_inscricao'`);
  // Matrícula: a unicidade passa a valer só para matrícula que ocupa vaga (ativa/trancada).
  // Assim, matrícula cancelada ou concluída não impede nova matrícula na mesma turma.
  await pool.query(`ALTER TABLE matriculas DROP CONSTRAINT IF EXISTS matriculas_aluno_id_turma_id_key`);
  await pool.query(`ALTER TABLE alunos DROP CONSTRAINT IF EXISTS alunos_modalidade_check`);
  await pool.query(`ALTER TABLE alunos ADD CONSTRAINT alunos_modalidade_check CHECK (modalidade IN ('pagante','pagante_parcial','bolsista','bolsista_iema','desconto_especial'))`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS uq_matricula_vaga ON matriculas (aluno_id, turma_id) WHERE status IN ('ativa','trancada')`);
  // Portal dos Pais: senha do responsável (primeiro acesso)
  await pool.query(`ALTER TABLE responsaveis ADD COLUMN IF NOT EXISTS senha_hash TEXT`);
  // Declarações emitidas (verificáveis por código)
  await pool.query(`CREATE TABLE IF NOT EXISTS declaracoes (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,
    tipo TEXT NOT NULL DEFAULT 'vinculo',
    aluno_id INTEGER REFERENCES alunos(id) ON DELETE SET NULL,
    aluno_nome TEXT NOT NULL,
    aluno_cpf TEXT,
    curso TEXT,
    modulo TEXT,
    turno TEXT,
    semestre TEXT,
    responsavel_id INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    emitida_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS modulo TEXT`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS semestre TEXT`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS modulos JSONB`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS total_semestres INTEGER`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS carga_horaria INTEGER`);
  await pool.query(`ALTER TABLE declaracoes ADD COLUMN IF NOT EXISTS emitida_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL`);
  // Recibo e Termo de rematrícula ONLINE (verificáveis por código/QR; via destinada ao responsável)
  await pool.query(`CREATE TABLE IF NOT EXISTS rematriculas_online (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,
    tipo TEXT NOT NULL,
    matricula_id INTEGER REFERENCES matriculas(id) ON DELETE SET NULL,
    aluno_id INTEGER REFERENCES alunos(id) ON DELETE SET NULL,
    aluno_nome TEXT NOT NULL,
    aluno_cpf TEXT,
    responsavel_id INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    responsavel_nome TEXT,
    curso TEXT,
    nivel TEXT,
    turma TEXT,
    turno TEXT,
    semestre TEXT,
    valor NUMERIC(10,2),
    forma TEXT,
    emitida_em TIMESTAMP DEFAULT NOW(),
    emitida_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL
  )`);
  await pool.query(`ALTER TABLE rematriculas_online ADD COLUMN IF NOT EXISTS conta_id INTEGER REFERENCES contas_receber(id) ON DELETE SET NULL`);
  await pool.query(`ALTER TABLE rematriculas_online ADD COLUMN IF NOT EXISTS referente TEXT`);
  // Folha de professores (hora-aula)
  await pool.query(`CREATE TABLE IF NOT EXISTS professor_horas (
    id SERIAL PRIMARY KEY,
    professor_id INTEGER NOT NULL REFERENCES professores(id) ON DELETE CASCADE,
    data DATE NOT NULL,
    horas NUMERIC(6,2) NOT NULL,
    valor_hora NUMERIC(10,2) NOT NULL,
    observacao TEXT,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`ALTER TABLE professores ADD COLUMN IF NOT EXISTS cpf TEXT`);
  await pool.query(`ALTER TABLE professores ADD COLUMN IF NOT EXISTS data_ingresso DATE`);
  await pool.query(`ALTER TABLE professores ADD COLUMN IF NOT EXISTS pix_tipo TEXT`);
  await pool.query(`ALTER TABLE professores ADD COLUMN IF NOT EXISTS pix_chave TEXT`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pre_matriculas (
    id SERIAL PRIMARY KEY,
    protocolo TEXT UNIQUE,
    semestre TEXT NOT NULL DEFAULT '2027.1',
    aluno_nome TEXT NOT NULL,
    aluno_cpf TEXT,
    aluno_nascimento DATE,
    aluno_whatsapp TEXT,
    aluno_telefone TEXT,
    aluno_email TEXT,
    responsavel_nome TEXT,
    responsavel_cpf TEXT,
    responsavel_whatsapp TEXT,
    modulo TEXT,
    turno TEXT,
    unidade TEXT DEFAULT 'IEMA Pleno Dr.º João Bacelar Portela',
    data_inscricao_opcao TEXT,
    como_soube TEXT,
    observacao TEXT,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','efetivada','cancelada')),
    aluno_id INTEGER,
    matricula_id INTEGER,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    efetivada_em TIMESTAMPTZ,
    efetivada_por INTEGER,
    observacao_interna TEXT
  )`);
  await pool.query(`ALTER TABLE pre_matriculas ADD COLUMN IF NOT EXISTS aluno_id INTEGER`);
  await pool.query(`ALTER TABLE pre_matriculas ADD COLUMN IF NOT EXISTS matricula_id INTEGER`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_pre_matriculas ON pre_matriculas (semestre, status, criado_em DESC)`);
  // --- Prova de Recuperacao / 2a Chamada (v4.12) ---
  await pool.query(`ALTER TABLE avaliacoes ADD COLUMN IF NOT EXISTS substitui_avaliacao_id INTEGER`);
  await pool.query(`CREATE TABLE IF NOT EXISTS provas_recuperacao (
    id SERIAL PRIMARY KEY,
    turma_id INTEGER NOT NULL,
    professor_id INTEGER,
    avaliacao_id INTEGER,
    substitui_avaliacao_id INTEGER,
    bimestre INTEGER NOT NULL DEFAULT 2,
    titulo TEXT NOT NULL DEFAULT 'Recuperacao / 2a Chamada',
    nota_maxima NUMERIC(5,2) NOT NULL DEFAULT 10,
    status TEXT NOT NULL DEFAULT 'rascunho' CHECK (status IN ('rascunho','liberada','encerrada')),
    criada_por TEXT,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    liberada_em TIMESTAMPTZ
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS prova_questoes (
    id SERIAL PRIMARY KEY,
    prova_id INTEGER NOT NULL REFERENCES provas_recuperacao(id) ON DELETE CASCADE,
    ordem INTEGER NOT NULL,
    tipo TEXT NOT NULL CHECK (tipo IN ('multipla','descritiva','audio')),
    enunciado TEXT NOT NULL,
    pontos NUMERIC(5,2) NOT NULL DEFAULT 0,
    opcoes JSONB,
    gabarito INTEGER,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS prova_alunos (
    id SERIAL PRIMARY KEY,
    prova_id INTEGER NOT NULL REFERENCES provas_recuperacao(id) ON DELETE CASCADE,
    matricula_id INTEGER NOT NULL,
    aluno_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','respondida','corrigida')),
    nota_final NUMERIC(5,2),
    respondida_em TIMESTAMPTZ,
    corrigida_em TIMESTAMPTZ,
    UNIQUE (prova_id, matricula_id)
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS prova_respostas (
    id SERIAL PRIMARY KEY,
    prova_id INTEGER NOT NULL REFERENCES provas_recuperacao(id) ON DELETE CASCADE,
    questao_id INTEGER NOT NULL REFERENCES prova_questoes(id) ON DELETE CASCADE,
    aluno_id INTEGER NOT NULL,
    resposta_texto TEXT,
    opcao_escolhida INTEGER,
    audio_base64 TEXT,
    audio_mime TEXT,
    pontos_obtidos NUMERIC(5,2),
    corrigida BOOLEAN DEFAULT FALSE,
    UNIQUE (questao_id, aluno_id)
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_prova_q ON prova_questoes (prova_id, ordem)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_prova_al ON prova_alunos (prova_id)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_prova_resp ON prova_respostas (prova_id, aluno_id)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS professor_pagamentos (
    id SERIAL PRIMARY KEY,
    professor_id INTEGER NOT NULL REFERENCES professores(id) ON DELETE CASCADE,
    referencia TEXT NOT NULL,
    data_pagamento DATE NOT NULL,
    valor NUMERIC(10,2) NOT NULL,
    forma TEXT,
    observacao TEXT,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_prof_pag_ref ON professor_pagamentos (professor_id, referencia)`);
  // ---------- Portal do Professor ----------
  await pool.query(`ALTER TABLE aulas ADD COLUMN IF NOT EXISTS professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL`);
  await pool.query(`ALTER TABLE aulas ADD COLUMN IF NOT EXISTS objetivo TEXT`);
  await pool.query(`ALTER TABLE aulas ADD COLUMN IF NOT EXISTS metodologia TEXT`);
  await pool.query(`ALTER TABLE aulas ADD COLUMN IF NOT EXISTS avaliacao TEXT`);
  await pool.query(`ALTER TABLE aulas ADD COLUMN IF NOT EXISTS habilidades TEXT[]`);
  await pool.query(`ALTER TABLE niveis ADD COLUMN IF NOT EXISTS plataforma_modulo TEXT`);
  await pool.query(`ALTER TABLE turmas ADD COLUMN IF NOT EXISTS plataforma_modulo TEXT`);
  await pool.query(`CREATE TABLE IF NOT EXISTS ocorrencias (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    turma_id INTEGER REFERENCES turmas(id) ON DELETE SET NULL,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    data DATE NOT NULL DEFAULT CURRENT_DATE,
    tipo TEXT NOT NULL DEFAULT 'pedagogica' CHECK (tipo IN ('comportamento','pedagogica','elogio','saude','outro')),
    titulo TEXT NOT NULL,
    descricao TEXT NOT NULL,
    visivel_responsavel BOOLEAN NOT NULL DEFAULT TRUE,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS atividades (
    id SERIAL PRIMARY KEY,
    turma_id INTEGER NOT NULL REFERENCES turmas(id) ON DELETE CASCADE,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    titulo TEXT NOT NULL,
    descricao TEXT,
    link TEXT,
    data_entrega DATE,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS atividade_arquivos (
    id SERIAL PRIMARY KEY,
    atividade_id INTEGER NOT NULL REFERENCES atividades(id) ON DELETE CASCADE,
    nome TEXT NOT NULL,
    mime TEXT NOT NULL,
    tamanho INTEGER NOT NULL,
    conteudo BYTEA NOT NULL,
    enviado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS aulas_virtuais (
    id SERIAL PRIMARY KEY,
    turma_id INTEGER NOT NULL REFERENCES turmas(id) ON DELETE CASCADE,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    data DATE NOT NULL,
    hora_inicio TEXT,
    hora_fim TEXT,
    link1 TEXT, link2 TEXT, link3 TEXT,
    instrucoes TEXT,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_aulas_virtuais_turma', `CREATE INDEX IF NOT EXISTS idx_aulas_virtuais_turma ON aulas_virtuais (turma_id, data)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_ocorrencias_aluno ON ocorrencias (aluno_id, data)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_atividades_turma ON atividades (turma_id, criado_em)`);
  // ---------- Reuniões de Pais (v3.52) ----------
  await pool.query(`CREATE TABLE IF NOT EXISTS reunioes_pais (
    id SERIAL PRIMARY KEY,
    titulo TEXT NOT NULL,
    data DATE NOT NULL,
    hora TEXT,
    semestre TEXT,
    descricao TEXT,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS reuniao_presencas (
    id SERIAL PRIMARY KEY,
    reuniao_id INTEGER NOT NULL REFERENCES reunioes_pais(id) ON DELETE CASCADE,
    responsavel_id INTEGER NOT NULL REFERENCES responsaveis(id) ON DELETE CASCADE,
    presente BOOLEAN NOT NULL DEFAULT TRUE,
    marcado_em TIMESTAMP DEFAULT NOW(),
    marcado_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    UNIQUE(reuniao_id, responsavel_id)
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_reuniao_presencas ON reuniao_presencas (reuniao_id, responsavel_id)`);
  await pool.query(`ALTER TABLE reunioes_pais ADD COLUMN IF NOT EXISTS turno TEXT`);
  // Justificativa de faltas (Portal dos Pais -> Pedagógico -> chamada)
  await pool.query(`CREATE TABLE IF NOT EXISTS justificativas_falta (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    responsavel_id INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    data_falta DATE NOT NULL,
    descricao TEXT,
    status TEXT NOT NULL DEFAULT 'pendente',
    observacao_gestao TEXT,
    analisada_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    analisada_em TIMESTAMP,
    criada_em TIMESTAMP DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS justificativa_arquivos (
    id SERIAL PRIMARY KEY,
    justificativa_id INTEGER NOT NULL REFERENCES justificativas_falta(id) ON DELETE CASCADE,
    nome TEXT NOT NULL,
    mime TEXT NOT NULL,
    tamanho INTEGER,
    conteudo BYTEA NOT NULL
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_justif_aluno ON justificativas_falta (aluno_id, status)`);
  await pool.query(`ALTER TABLE frequencias ADD COLUMN IF NOT EXISTS justificada BOOLEAN DEFAULT FALSE`);
  await pool.query(`ALTER TABLE frequencias ADD COLUMN IF NOT EXISTS justificativa_falta_id INTEGER REFERENCES justificativas_falta(id) ON DELETE SET NULL`);
  // ---------- Controle de leitura / não lidos (v3.53) ----------
  await pool.query(`CREATE TABLE IF NOT EXISTS leituras (
    id SERIAL PRIMARY KEY,
    perfil TEXT NOT NULL CHECK (perfil IN ('responsavel','professor')),
    usuario_id INTEGER NOT NULL,
    tipo TEXT NOT NULL CHECK (tipo IN ('aviso','ocorrencia')),
    item_id INTEGER NOT NULL,
    lido_em TIMESTAMP DEFAULT NOW(),
    UNIQUE(perfil, usuario_id, tipo, item_id)
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_leituras ON leituras (perfil, usuario_id, tipo)`);
  // ---------- Carteira Estudantil (v3.32) ----------
  await migrar('aluno_fotos', `CREATE TABLE IF NOT EXISTS aluno_fotos (
    aluno_id INTEGER PRIMARY KEY REFERENCES alunos(id) ON DELETE CASCADE,
    mime TEXT NOT NULL,
    tamanho INTEGER NOT NULL,
    conteudo BYTEA NOT NULL,
    enviada_por INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    enviada_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('carteiras', `CREATE TABLE IF NOT EXISTS carteiras (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,
    aluno_id INTEGER REFERENCES alunos(id) ON DELETE SET NULL,
    aluno_nome TEXT NOT NULL,
    aluno_cpf TEXT,
    aluno_codigo TEXT,
    curso TEXT,
    modulo TEXT,
    turma_nome TEXT,
    turno TEXT,
    semestre TEXT NOT NULL,
    validade DATE,
    emitida_em TIMESTAMP DEFAULT NOW(),
    emitida_por_responsavel INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL
  )`);
  await migrar('carteiras', `ALTER TABLE carteiras ADD COLUMN IF NOT EXISTS aluno_cpf TEXT`);
  await migrar('idx_carteiras_aluno_semestre', `CREATE UNIQUE INDEX IF NOT EXISTS idx_carteiras_aluno_semestre ON carteiras (aluno_id, semestre)`);
  // ---------- Documentos do professor: foto, carteira e declaração de vínculo ----------
  await migrar('professor_fotos', `CREATE TABLE IF NOT EXISTS professor_fotos (
    professor_id INTEGER PRIMARY KEY REFERENCES professores(id) ON DELETE CASCADE,
    mime TEXT NOT NULL,
    tamanho INTEGER NOT NULL,
    conteudo BYTEA NOT NULL,
    enviada_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('carteiras_professor', `CREATE TABLE IF NOT EXISTS carteiras_professor (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    professor_nome TEXT NOT NULL,
    professor_cpf TEXT,
    professor_codigo TEXT,
    formacao TEXT,
    funcao TEXT,
    turnos TEXT,
    semestre TEXT NOT NULL,
    validade DATE,
    emitida_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_cartprof_prof_sem', `CREATE UNIQUE INDEX IF NOT EXISTS idx_cartprof_prof_sem ON carteiras_professor (professor_id, semestre)`);
  await migrar('declaracoes_professor', `CREATE TABLE IF NOT EXISTS declaracoes_professor (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE NOT NULL,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    professor_nome TEXT NOT NULL,
    professor_cpf TEXT,
    formacao TEXT,
    funcao TEXT,
    data_ingresso DATE,
    turmas_resumo TEXT,
    turnos TEXT,
    semestre TEXT,
    vigencia_inicio DATE,
    vigencia_fim DATE,
    emitida_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_declprof_prof_vig', `CREATE UNIQUE INDEX IF NOT EXISTS idx_declprof_prof_vig ON declaracoes_professor (professor_id, vigencia_inicio)`);
  // ---------- Calendário acadêmico, Circulares e Sistema de Avaliação (v3.33) ----------
  await migrar('avaliacoes', `ALTER TABLE avaliacoes ADD COLUMN IF NOT EXISTS bimestre INTEGER`);
  await pool.query(`ALTER TABLE notas ADD COLUMN IF NOT EXISTS manual BOOLEAN NOT NULL DEFAULT FALSE`);
  await migrar('calendario', `CREATE TABLE IF NOT EXISTS calendario (
    id SERIAL PRIMARY KEY,
    semestre TEXT NOT NULL,
    data DATE NOT NULL,
    titulo TEXT NOT NULL,
    detalhe TEXT,
    modalidade TEXT NOT NULL DEFAULT 'Presencial',
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_calendario_evento', `CREATE UNIQUE INDEX IF NOT EXISTS idx_calendario_evento ON calendario (semestre, data, titulo)`);
  await migrar('circulares', `CREATE TABLE IF NOT EXISTS circulares (
    id SERIAL PRIMARY KEY,
    numero TEXT,
    titulo TEXT NOT NULL,
    corpo TEXT NOT NULL,
    destino TEXT NOT NULL DEFAULT 'professores',
    semestre TEXT,
    publicada BOOLEAN NOT NULL DEFAULT TRUE,
    criada_em TIMESTAMP DEFAULT NOW(),
    criada_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL
  )`);
  await migrar('termos_adesao', `CREATE TABLE IF NOT EXISTS termos_adesao (
    id SERIAL PRIMARY KEY,
    codigo TEXT UNIQUE,
    professor_id INTEGER REFERENCES professores(id) ON DELETE SET NULL,
    usuario_id INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    nome TEXT NOT NULL,
    cpf TEXT,
    rg TEXT,
    data_nascimento DATE,
    qualificacao TEXT,
    endereco TEXT,
    telefone TEXT,
    email TEXT,
    turmas_resumo TEXT,
    turnos TEXT,
    vigencia_inicio DATE NOT NULL,
    vigencia_fim DATE NOT NULL,
    valor_hora NUMERIC(10,2),
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','aceito')),
    assinado_em TIMESTAMP DEFAULT NOW(),
    aceito_em TIMESTAMP,
    aceito_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    aceito_por_nome TEXT
  )`);
  await migrar('idx_termo_prof_vigencia', `CREATE UNIQUE INDEX IF NOT EXISTS idx_termo_prof_vigencia ON termos_adesao (professor_id, vigencia_inicio)`);
  await migrar('circular_leituras', `CREATE TABLE IF NOT EXISTS circular_leituras (
    circular_id INTEGER NOT NULL REFERENCES circulares(id) ON DELETE CASCADE,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    lida_em TIMESTAMP DEFAULT NOW(),
    PRIMARY KEY (circular_id, usuario_id)
  )`);
  await migrar('formados', `CREATE TABLE IF NOT EXISTS formados (
    id SERIAL PRIMARY KEY, nome_aluno TEXT NOT NULL, responsavel TEXT, ano_conclusao TEXT, whatsapp TEXT,
    certificado_emitido BOOLEAN NOT NULL DEFAULT FALSE, entregue BOOLEAN NOT NULL DEFAULT FALSE,
    data_entrega DATE, responsavel_recebeu TEXT,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(), atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  // English Platform: liberação de acesso por aluno.
  // Fluxo: PIX pago na plataforma -> solicitação (status 'pendente') -> master autoriza aqui -> acesso liberado.
  await migrar('english_platform_acesso', `CREATE TABLE IF NOT EXISTS english_platform_acesso (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL UNIQUE REFERENCES alunos(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','autorizado','revogado')),
    solicitado_por INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    pago_em TIMESTAMP,
    pagamento_ref TEXT,
    valor NUMERIC(10,2),
    autorizado_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    autorizado_em TIMESTAMP,
    criado_em TIMESTAMP DEFAULT NOW(),
    atualizado_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_ep_status', `CREATE INDEX IF NOT EXISTS idx_ep_status ON english_platform_acesso (status)`);
  // English Platform: progresso/respostas/áudio por aluno (backup no banco = fonte da verdade).
  await migrar('english_platform_progresso', `CREATE TABLE IF NOT EXISTS english_platform_progresso (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    modulo_key TEXT NOT NULL,
    atividade_idx INTEGER NOT NULL DEFAULT 0,
    estacao TEXT NOT NULL,
    concluida BOOLEAN NOT NULL DEFAULT FALSE,
    respostas JSONB,
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (aluno_id, modulo_key, atividade_idx, estacao)
  )`);
  await migrar('idx_ep_prog_aluno', `CREATE INDEX IF NOT EXISTS idx_ep_prog_aluno ON english_platform_progresso (aluno_id)`);
  // Áudio separado da tabela de progresso (tira os blobs da tabela quente; reduz backup).
  await migrar('ep_audio_tabela', `CREATE TABLE IF NOT EXISTS english_platform_audio (
    progresso_id INTEGER PRIMARY KEY REFERENCES english_platform_progresso(id) ON DELETE CASCADE,
    audio_base64 TEXT NOT NULL,
    audio_mime TEXT,
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await migrar('ep_audio_migrar', `DO $mig$ BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'english_platform_progresso' AND column_name = 'audio_base64') THEN
      INSERT INTO english_platform_audio (progresso_id, audio_base64, audio_mime, atualizado_em)
        SELECT id, audio_base64, COALESCE(audio_mime, 'audio/webm'), atualizado_em
          FROM english_platform_progresso WHERE audio_base64 IS NOT NULL
        ON CONFLICT (progresso_id) DO NOTHING;
      ALTER TABLE english_platform_progresso DROP COLUMN audio_base64;
      ALTER TABLE english_platform_progresso DROP COLUMN audio_mime;
    END IF;
  END $mig$;`);
  // SVA (Atividade Programada Virtual): conclusão por aluno (existir a linha = concluiu).
  await migrar('sva_conclusoes', `CREATE TABLE IF NOT EXISTS sva_conclusoes (
    aluno_id INTEGER PRIMARY KEY REFERENCES alunos(id) ON DELETE CASCADE,
    modulo_key TEXT,
    turno TEXT,
    concluido_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  // Controle de Almoço: cardápio por data + escolhas dos professores.
  await migrar('almoco_cardapio', `CREATE TABLE IF NOT EXISTS almoco_cardapio (
    id SERIAL PRIMARY KEY,
    data DATE NOT NULL UNIQUE,
    proteina1 TEXT, proteina2 TEXT, proteina3 TEXT,
    arroz1 TEXT, arroz2 TEXT,
    salada1 TEXT, salada2 TEXT,
    feijao1 TEXT, feijao2 TEXT,
    farofa1 TEXT, farofa2 TEXT,
    macarrao1 TEXT, macarrao2 TEXT,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await migrar('almoco_escolhas', `CREATE TABLE IF NOT EXISTS almoco_escolhas (
    id SERIAL PRIMARY KEY,
    cardapio_id INTEGER NOT NULL REFERENCES almoco_cardapio(id) ON DELETE CASCADE,
    professor_id INTEGER REFERENCES professores(id) ON DELETE CASCADE,
    nome_avulso TEXT,
    funcao TEXT,
    proteina TEXT, arroz TEXT, salada TEXT, feijao TEXT, farofa TEXT, macarrao TEXT,
    atualizado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (cardapio_id, professor_id)
  )`);
  // Bases já existentes: relaxa professor_id e adiciona campos de avulso.
  await migrar('almoco_escolhas_prof_null', `ALTER TABLE almoco_escolhas ALTER COLUMN professor_id DROP NOT NULL`);
  await migrar('almoco_escolhas_nome_avulso', `ALTER TABLE almoco_escolhas ADD COLUMN IF NOT EXISTS nome_avulso TEXT`);
  await migrar('almoco_escolhas_funcao', `ALTER TABLE almoco_escolhas ADD COLUMN IF NOT EXISTS funcao TEXT`);
  await migrar('almoco_cardapio_macarrao1', `ALTER TABLE almoco_cardapio ADD COLUMN IF NOT EXISTS macarrao1 TEXT`);
  await migrar('almoco_cardapio_macarrao2', `ALTER TABLE almoco_cardapio ADD COLUMN IF NOT EXISTS macarrao2 TEXT`);
  await migrar('almoco_escolhas_macarrao', `ALTER TABLE almoco_escolhas ADD COLUMN IF NOT EXISTS macarrao TEXT`);
  await migrar('english_dialogos', `CREATE TABLE IF NOT EXISTS english_dialogos (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    titulo TEXT NOT NULL,
    conteudo JSONB NOT NULL DEFAULT '{}'::jsonb,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await migrar('idx_english_dialogos_aluno', `CREATE INDEX IF NOT EXISTS idx_english_dialogos_aluno ON english_dialogos (aluno_id)`);
  await migrar('pix_comprovantes', `CREATE TABLE IF NOT EXISTS pix_comprovantes (
    id SERIAL PRIMARY KEY,
    conta_id INTEGER REFERENCES contas_receber(id) ON DELETE SET NULL,
    aluno_id INTEGER REFERENCES alunos(id) ON DELETE SET NULL,
    responsavel_id INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    descricao TEXT,
    valor NUMERIC(10,2),
    arquivo_base64 TEXT NOT NULL,
    mime TEXT,
    nome_arquivo TEXT,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','baixado','recusado')),
    observacao TEXT,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolvido_em TIMESTAMPTZ,
    resolvido_por INTEGER REFERENCES usuarios(id)
  )`);
  await migrar('idx_pix_comprovantes_status', `CREATE INDEX IF NOT EXISTS idx_pix_comprovantes_status ON pix_comprovantes (status, criado_em DESC)`);
  // Entrega de livros: registro por matrícula (existir a linha = livro entregue).
  await migrar('entrega_livros', `CREATE TABLE IF NOT EXISTS entrega_livros (
    matricula_id INTEGER PRIMARY KEY REFERENCES matriculas(id) ON DELETE CASCADE,
    data_entrega DATE NOT NULL DEFAULT CURRENT_DATE,
    entregue_por TEXT,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  // English Platform: cobranças PIX do credenciamento (R$35 × nº de filhos, um pagamento por família).
  await migrar('english_platform_pagamentos', `CREATE TABLE IF NOT EXISTS english_platform_pagamentos (
    txid TEXT PRIMARY KEY,
    responsavel_id INTEGER REFERENCES responsaveis(id) ON DELETE SET NULL,
    valor NUMERIC(10,2) NOT NULL,
    copia_cola TEXT,
    status TEXT NOT NULL DEFAULT 'ATIVA',
    criado_em TIMESTAMP DEFAULT NOW(),
    pago_em TIMESTAMP
  )`);
  await migrar('idx_ep_pag_resp', `CREATE INDEX IF NOT EXISTS idx_ep_pag_resp ON english_platform_pagamentos (responsavel_id, status)`);
  await migrar('ep_pag_expira', `ALTER TABLE english_platform_pagamentos ADD COLUMN IF NOT EXISTS expira_em TIMESTAMP`);
  // Índices nas FKs mais usadas em JOIN/filtro (login do Portal, EP, boletos): antes só 5 índices p/ 36 tabelas.
  await migrar('idx_ar_responsavel', `CREATE INDEX IF NOT EXISTS idx_ar_responsavel ON aluno_responsavel (responsavel_id)`);
  await migrar('idx_ar_aluno', `CREATE INDEX IF NOT EXISTS idx_ar_aluno ON aluno_responsavel (aluno_id)`);
  await migrar('idx_matriculas_aluno', `CREATE INDEX IF NOT EXISTS idx_matriculas_aluno ON matriculas (aluno_id, status)`);
  // Índices adicionais nas tabelas quentes (análise de desempenho).
  await migrar('idx_avaliacoes_turma', `CREATE INDEX IF NOT EXISTS idx_avaliacoes_turma ON avaliacoes (turma_id)`);
  await migrar('idx_notas_matricula', `CREATE INDEX IF NOT EXISTS idx_notas_matricula ON notas (matricula_id)`);
  await migrar('idx_aulas_turma', `CREATE INDEX IF NOT EXISTS idx_aulas_turma ON aulas (turma_id, data)`);
  await migrar('idx_frequencias_aula', `CREATE INDEX IF NOT EXISTS idx_frequencias_aula ON frequencias (aula_id)`);
  await migrar('idx_matriculas_turma', `CREATE INDEX IF NOT EXISTS idx_matriculas_turma ON matriculas (turma_id, status)`);
  await migrar('idx_turmas_professor', `CREATE INDEX IF NOT EXISTS idx_turmas_professor ON turmas (professor_id)`);
  await migrar('idx_cr_aluno', `CREATE INDEX IF NOT EXISTS idx_cr_aluno ON contas_receber (aluno_id)`);
  await migrar('idx_cr_matricula', `CREATE INDEX IF NOT EXISTS idx_cr_matricula ON contas_receber (matricula_id)`);
  await migrar('idx_cr_status_venc', `CREATE INDEX IF NOT EXISTS idx_cr_status_venc ON contas_receber (status, vencimento)`);
  await migrar('idx_cr_competencia', `CREATE INDEX IF NOT EXISTS idx_cr_competencia ON contas_receber (competencia)`);
  await migrar('rematriculas_2027', `CREATE TABLE IF NOT EXISTS rematriculas_2027 (
    id SERIAL PRIMARY KEY,
    aluno_id INTEGER NOT NULL REFERENCES alunos(id) ON DELETE CASCADE,
    matricula_origem_id INTEGER REFERENCES matriculas(id) ON DELETE SET NULL,
    semestre TEXT NOT NULL DEFAULT '2027.1',
    turma_destino_id INTEGER REFERENCES turmas(id) ON DELETE SET NULL,
    autorizacao_manual BOOLEAN NOT NULL DEFAULT FALSE,
    autorizado_por INTEGER REFERENCES usuarios(id) ON DELETE SET NULL,
    autorizado_em TIMESTAMP,
    aceite_termo BOOLEAN NOT NULL DEFAULT FALSE,
    aceite_em TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','pago','efetivada','cancelada')),
    valor_taxa NUMERIC(10,2),
    matricula_nova_id INTEGER REFERENCES matriculas(id) ON DELETE SET NULL,
    taxa_conta_id INTEGER REFERENCES contas_receber(id) ON DELETE SET NULL,
    recibo_codigo TEXT,
    termo_codigo TEXT,
    pago_em TIMESTAMP,
    efetivada_em TIMESTAMP,
    criado_em TIMESTAMP DEFAULT NOW(),
    UNIQUE (aluno_id, semestre)
  )`);
  await migrar('rematricula_pagamentos', `CREATE TABLE IF NOT EXISTS rematricula_pagamentos (
    id SERIAL PRIMARY KEY,
    txid TEXT UNIQUE NOT NULL,
    rematricula_id INTEGER NOT NULL REFERENCES rematriculas_2027(id) ON DELETE CASCADE,
    valor NUMERIC(10,2) NOT NULL,
    copia_cola TEXT,
    status TEXT NOT NULL DEFAULT 'ATIVA' CHECK (status IN ('ATIVA','CONCLUIDA')),
    expira_em TIMESTAMP,
    pago_em TIMESTAMP,
    criado_em TIMESTAMP DEFAULT NOW()
  )`);
  await migrar('idx_rem_aluno', `CREATE INDEX IF NOT EXISTS idx_rem_aluno ON rematriculas_2027 (aluno_id, semestre)`);
  await migrar('idx_rem_pag_txid', `CREATE INDEX IF NOT EXISTS idx_rem_pag_txid ON rematricula_pagamentos (txid)`);
  await migrar('turmas_gerada_de', `ALTER TABLE turmas ADD COLUMN IF NOT EXISTS gerada_de_turma_id INTEGER REFERENCES turmas(id) ON DELETE SET NULL`);
  await migrar('mat_notas_encerradas', `ALTER TABLE matriculas ADD COLUMN IF NOT EXISTS notas_encerradas_em TIMESTAMP`);
  await migrar('mat_resultado_recuperacao', `ALTER TABLE matriculas DROP CONSTRAINT IF EXISTS matriculas_resultado_check`);
  await migrar('mat_resultado_recuperacao2', `ALTER TABLE matriculas ADD CONSTRAINT matriculas_resultado_check CHECK (resultado IN ('aprovado','reprovado','recuperacao'))`);
  await migrar('english_platform_vistos', `CREATE TABLE IF NOT EXISTS english_platform_vistos (
    id SERIAL PRIMARY KEY,
    professor_id INTEGER NOT NULL REFERENCES professores(id) ON DELETE CASCADE,
    turma_id INTEGER NOT NULL REFERENCES turmas(id) ON DELETE CASCADE,
    data DATE NOT NULL DEFAULT CURRENT_DATE,
    criado_em TIMESTAMP DEFAULT NOW(),
    UNIQUE (professor_id, turma_id, data)
  )`);
  await migrar('idx_ep_vistos', `CREATE INDEX IF NOT EXISTS idx_ep_vistos ON english_platform_vistos (turma_id, data)`);
  await migrar('aulas_criado_em', `ALTER TABLE aulas ADD COLUMN IF NOT EXISTS criado_em TIMESTAMP`);
  await migrar('frequencias_criado_em', `ALTER TABLE frequencias ADD COLUMN IF NOT EXISTS criado_em TIMESTAMP`);
  await migrar('idx_professor_horas_prof', `CREATE INDEX IF NOT EXISTS idx_professor_horas_prof ON professor_horas (professor_id, data)`);
  await migrar('idx_ep_prog_ativ', `CREATE INDEX IF NOT EXISTS idx_ep_prog_ativ ON english_platform_progresso (aluno_id, atividade_idx)`);
  await migrar('idx_ep_prog_atualizado', `CREATE INDEX IF NOT EXISTS idx_ep_prog_atualizado ON english_platform_progresso (atualizado_em)`);
  try { await seedCalendario(); } catch (e) { falhasMigracao.push('seed calendario: ' + e.message); console.error('Falha ao semear o calendário:', e.message); }
  try { await seedConfiguracoes(); } catch (e) { falhasMigracao.push('seed configuracoes: ' + e.message); console.error('Falha ao semear as configurações:', e.message); }
  await seedCursosNiveis();
  await seedMaster();
  console.log('Banco verificado/criado com sucesso.');
}

// ---------- Seeds de configurações padrão ----------
// Calendário oficial 2026.2 — semeado uma única vez; edições da Gestão nunca são sobrescritas
// Migração tolerante: registra a falha e segue, para um erro pontual não derrubar o sistema inteiro
const falhasMigracao = [];
async function migrar(rotulo, sql) {
  try { await pool.query(sql); }
  catch (e) {
    falhasMigracao.push(rotulo + ': ' + e.message);
    console.error(`MIGRAÇÃO FALHOU [${rotulo}] — ${e.message}`);
  }
}

async function seedCalendario() {
  const SEMESTRE = '2026.2';
  const existe = await pool.query(`SELECT 1 FROM calendario WHERE semestre = $1 LIMIT 1`, [SEMESTRE]);
  if (existe.rows.length) return;
  const IEMA = 'Plataforma Virtual · Sábado letivo IEMA Pleno Dr.º João Bacelar Portela';
  const eventos = [
    ['2026-08-01', 'TCAA / Acolhimento', 'Aplicação do Teste de Conhecimentos Acumulados dos (as) alunos (as)', 'Presencial'],
    ['2026-08-08', 'Aula I', null, 'Presencial'],
    ['2026-08-15', 'Aula II', null, 'Presencial'],
    ['2026-08-22', 'Aula III', IEMA, 'Online'],
    ['2026-08-29', 'Aula IV', null, 'Presencial'],
    ['2026-09-05', 'Aula V', null, 'Presencial'],
    ['2026-09-12', 'Aula VI', IEMA, 'Online'],
    ['2026-09-19', 'Aula VII', null, 'Presencial'],
    ['2026-09-26', 'Aula VIII', null, 'Presencial'],
    ['2026-10-03', 'Aula IX', 'Plataforma Virtual · Eleições 2026', 'Online'],
    ['2026-10-10', 'Aula X', IEMA, 'Online'],
    ['2026-10-17', 'Aula XI', null, 'Presencial'],
    ['2026-10-24', 'Aula XII', IEMA, 'Online'],
    ['2026-10-31', 'Aula XIII', null, 'Presencial'],
    ['2026-11-07', 'Aula XIV', IEMA, 'Online'],
    ['2026-11-14', 'Aula XV', null, 'Presencial'],
    ['2026-11-21', 'Aula XVI', null, 'Presencial'],
    ['2026-11-28', 'Aula XVII', IEMA, 'Online'],
    ['2026-12-05', 'Aula XVIII', null, 'Presencial'],
    ['2026-12-12', 'II Avaliação', null, 'Presencial'],
    ['2026-12-19', 'Recuperação / Prova Final', null, 'Presencial'],
    ['2027-01-09', 'Rematrícula 2027.1', 'Rematrícula para o semestre 2027.1', 'Presencial'],
    ['2027-01-16', 'Rematrícula 2027.1', 'Rematrícula para o semestre 2027.1', 'Presencial']
  ];
  for (const [data, titulo, detalhe, modalidade] of eventos) {
    await pool.query(
      `INSERT INTO calendario (semestre, data, titulo, detalhe, modalidade) VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (semestre, data, titulo) DO NOTHING`,
      [SEMESTRE, data, titulo, detalhe, modalidade]);
  }
  console.log('Calendário 2026.2 semeado.');
}

async function seedConfiguracoes() {
  const padroes = [
    ['semestre_vigente', JSON.stringify('2026.2'), 'Semestre letivo vigente (formato AAAA.S)'],
    ['capacidade_padrao_turma', JSON.stringify(15), 'Capacidade padrão de alunos por turma (ajustável por turma)'],
    ['media_aprovacao', JSON.stringify(7), 'Média mínima para aprovação (0 a 10)'],
    ['frequencia_minima', JSON.stringify(75), 'Frequência mínima para aprovação (%)'],
    ['parcelas_semestre', JSON.stringify(6), 'Quantidade de mensalidades geradas por matrícula no semestre'],
    ['dia_vencimento', JSON.stringify(10), 'Dia padrão de vencimento das mensalidades'],
    ['taxa_matricula', JSON.stringify(0), 'Valor padrão da taxa de matrícula (R$) — ajustável no ato, paga sempre no ato'],
    ['valor_plataforma', JSON.stringify(35), 'Valor da Taxa da Plataforma Acadêmica (R$) — lançada 1x por semestre'],
    ['desconto_pontualidade', JSON.stringify(30), 'Desconto de pontualidade (R$) abatido da mensalidade paga até o vencimento'],
    ['multa_atraso', JSON.stringify({ ativa: false, multa_percentual: 2, juros_dia_percentual: 0.033 }), 'Multa e juros por atraso (aplicados quando ativa = true)'],
    ['descontos_disponiveis', JSON.stringify([25, 50, 100]), 'Percentuais de desconto disponíveis para Pagante Parcial (bolsista = 100)'],
    ['mensalidades', JSON.stringify({ 'Inglês': 0, 'Espanhol': 0 }), 'Valor da mensalidade integral por curso (R$) — definir antes das matrículas'],
    ['rematricula_online_aberta', JSON.stringify(false), 'Rematrícula online 2027.1 — janela aberta (true/false)'],
    ['rematricula_datas', JSON.stringify(['2026-12-30', '2027-01-07', '2027-01-08']), 'Datas (YYYY-MM-DD) em que a rematrícula online fica disponível; fora delas, só com autorização manual'],
    ['rematricula_data_corte', JSON.stringify('2026-12-12'), 'Rematrícula online — quitado até esta data (vencimentos até aqui não podem estar em aberto)'],
    ['rematricula_semestre', JSON.stringify('2027.1'), 'Semestre alvo da rematrícula online'],
    ['rematricula_taxa', JSON.stringify(240), 'Valor da taxa de rematrícula até a data de virada (R$)'],
    ['rematricula_taxa_apos', JSON.stringify(270), 'Valor da taxa de rematrícula após a data de virada (R$)'],
    ['rematricula_taxa_virada', JSON.stringify('2027-01-09'), 'Até esta data (inclusive) a taxa é a normal; a partir do dia seguinte, a majorada'],
    ['rematricula_fique_ligado_url', JSON.stringify(''), 'URL do documento Fique Ligado 2027.1 (entregue após a confirmação do pagamento)'],
    ['rematricula_fique_ligado_texto', JSON.stringify(''), 'Texto do documento Fique Ligado 2027.1 — gerado no Portal após a confirmação do pagamento (um parágrafo por linha)'],
    ['formas_pagamento', JSON.stringify(['PIX', 'DINHEIRO', 'CARTÃO DE CRÉDITO', 'CARTÃO DE DÉBITO', 'TRANSFERÊNCIA', 'MISTO']), 'Formas de pagamento aceitas'],
    ['pix_chave_aleatoria', JSON.stringify(''), 'Chave PIX aleatória exibida ao responsável para pagamento manual da mensalidade'],
    ['pix_qr_imagem', JSON.stringify(''), 'Imagem (data URL) do QR Code fixo do PIX exibido ao responsável'],
    ['pix_chave_vencida', JSON.stringify(''), 'Chave PIX exibida ao responsável quando a parcela está vencida (após o vencimento)'],
    ['pix_qr_vencida', JSON.stringify(''), 'Imagem (data URL) do QR Code exibido quando a parcela está vencida'],
    ['categorias_contas_pagar', JSON.stringify(['Aluguel', 'Energia', 'Água/Internet', 'Salários', 'Material Didático', 'Manutenção', 'Outros']), 'Categorias de contas a pagar'],
    ['categorias_contas_receber', JSON.stringify(['Mensalidade', 'Matrícula', 'Material', 'Evento', 'Outros']), 'Categorias de contas a receber'],
    ['dados_instituicao', JSON.stringify({
      nome: 'Centro Maranhense de Idiomas e Culturas — CEMIC',
      cnpj: '24.203.264/0001-00', endereco: 'São Luís - MA', telefone: '', email: '', logo_url: ''
    }), 'Dados institucionais usados em documentos e PDFs'],
    ['modelo_boletim', JSON.stringify({ titulo: 'Boletim de Desempenho', exibir_frequencia: true, exibir_observacoes: true, rodape: 'Documento emitido pelo CEMIC.' }), 'Modelo do boletim do aluno'],
    ['modelo_historico', JSON.stringify({ titulo: 'Histórico Escolar', exibir_carga_horaria: true, rodape: 'Documento emitido pelo CEMIC.' }), 'Modelo do histórico do aluno'],
    ['sistema_avaliacao', JSON.stringify({
      bimestres: 2,
      nota_maxima: 10,
      etapas: {
        '1': [
          { nome: 'Participação nas atividades', peso: 1 },
          { nome: 'Prova escrita', peso: 1 },
          { nome: 'Desempenho na Plataforma', peso: 1 }
        ],
        '2': [
          { nome: 'Prova escrita', peso: 1 },
          { nome: 'Prova oral', peso: 1 },
          { nome: 'Desempenho na Plataforma', peso: 1 }
        ]
      }
    }), 'Composição da nota por bimestre (etapas e pesos) — base para as avaliações das turmas'],
    ['calendario_observacao', JSON.stringify('O presente calendário está sujeito a modificações, considerando o Calendário Escolar Regular do IEMA Pleno Dr.º João Bacelar Portela.'), 'Observação exibida ao pé do calendário acadêmico'],
    ['valor_hora_aula', JSON.stringify(0), 'Valor padrão da hora-aula do professor (R$)'],
    ['bimestre_periodos', JSON.stringify({ '1': { inicio: '2026-08-01', fim: '2026-10-15' }, '2': { inicio: '2026-10-16', fim: '2026-12-16' } }), 'Períodos dos bimestres (início e fim) usados na geração de notas da Plataforma']
  ];
  for (const [chave, valor, descricao] of padroes) {
    await pool.query(
      `INSERT INTO configuracoes (chave, valor, descricao) VALUES ($1, $2, $3) ON CONFLICT (chave) DO NOTHING`,
      [chave, valor, descricao]
    );
  }
}

// ---------- Seeds de cursos e níveis ----------
async function seedCursosNiveis() {
  const cursos = ['Inglês', 'Espanhol'];
  const niveis = ['Kids', 'Basic', 'Pre-Intermediate', 'Intermediate', 'Advanced'];
  for (const nomeCurso of cursos) {
    const c = await pool.query(
      `INSERT INTO cursos (nome) VALUES ($1) ON CONFLICT (nome) DO UPDATE SET nome = EXCLUDED.nome RETURNING id`,
      [nomeCurso]
    );
    const cursoId = c.rows[0].id;
    for (let i = 0; i < niveis.length; i++) {
      await pool.query(
        `INSERT INTO niveis (curso_id, nome, ordem) VALUES ($1, $2, $3) ON CONFLICT (curso_id, nome) DO NOTHING`,
        [cursoId, niveis[i], i + 1]
      );
    }
  }
}

// ---------- Bootstrap do usuário master ----------
async function seedMaster() {
  const existe = await pool.query(`SELECT id FROM usuarios WHERE perfil = 'master' LIMIT 1`);
  if (existe.rows.length > 0) return;
  if (!MASTER_SENHA) {
    console.warn('AVISO: nenhum usuário master existe e MASTER_SENHA não foi definida. Defina MASTER_CPF e MASTER_SENHA nas variáveis do Railway e reinicie.');
    return;
  }
  const hash = await bcrypt.hash(MASTER_SENHA, 10);
  await pool.query(
    `INSERT INTO usuarios (nome, cpf, senha_hash, perfil, status) VALUES ($1, $2, $3, 'master', 'ativo')`,
    ['Paulo (Master)', MASTER_CPF, hash]
  );
  console.log('Usuário master criado a partir das variáveis de ambiente.');
}

// ============================================================
// 2. AUTENTICAÇÃO E MIDDLEWARES
// ============================================================
const limiterLogin = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  // Conta tentativas por CPF, não por IP: numa escola, dezenas de professores
  // saem pelo mesmo IP (Wi-Fi/NAT) e travariam uns aos outros. O CPF isola cada conta.
  keyGenerator: (req) => {
    const cpf = String((req.body && req.body.cpf) || '').replace(/\D/g, '');
    return cpf || (req.ip || 'sem-ip');
  },
  // Só tentativas malsucedidas contam; quem acerta a senha nunca é barrado.
  skipSuccessfulRequests: true,
  message: { erro: 'Muitas tentativas para este CPF. Aguarde alguns minutos ou peça à secretaria para redefinir seu acesso.' }
});

// Primeiro acesso (criar senha): balde próprio, por CPF, para NÃO consumir o orçamento de login.
const limiterPrimeiroAcesso = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    const cpf = String((req.body && req.body.cpf) || '').replace(/\D/g, '');
    return 'pa:' + (cpf || (req.ip || 'sem-ip'));
  },
  skipSuccessfulRequests: true,
  message: { erro: 'Muitas tentativas de primeiro acesso. Aguarde alguns minutos ou peça ajuda à secretaria.' }
});

const limiterPublico = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { erro: 'Muitas requisições. Aguarde alguns instantes e tente novamente.' }
});

// Leitura leve dos dados institucionais (nome/CNPJ), chamada 1x ao entrar nos portais.
// Fica separada e folgada porque dezenas de pais podem cair no mesmo IP público
// (Wi-Fi da escola numa reunião, ou CGNAT das operadoras móveis) e travariam uns aos
// outros no limite de 30/min. As rotas sensíveis (pré-inscrição, rematrícula, PIX)
// continuam no limiterPublico de 30/min.
const limiterInstitucional = rateLimit({
  windowMs: 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { erro: 'Muitas requisições. Aguarde alguns instantes e tente novamente.' }
});

// IA da English Platform (assistente + dicionário): limita custo/abuso mesmo com login.
const limiterIA = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { erro: 'Muitas perguntas em pouco tempo. Aguarde um instante.' }
});

function autenticar(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ erro: 'Token não fornecido.' });
  try {
    req.usuario = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ erro: 'Token inválido ou expirado.' });
  }
}

function exigirPerfil(...perfis) {
  return (req, res, next) => {
    if (!perfis.includes(req.usuario.perfil)) {
      return res.status(403).json({ erro: 'Acesso negado para o seu perfil.' });
    }
    next();
  };
}

const somenteGestao = exigirPerfil('master', 'secretaria');

function autenticarResponsavel(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ erro: 'Sessão não encontrada. Faça login.' });
  try {
    const dados = jwt.verify(token, JWT_SECRET);
    if (dados.perfil !== 'responsavel') return res.status(403).json({ erro: 'Acesso negado.' });
    req.responsavelId = dados.responsavel_id;
    req.responsavelNome = dados.nome;
    next();
  } catch {
    return res.status(401).json({ erro: 'Sessão inválida ou expirada. Faça login novamente.' });
  }
}
// Aceita responsável (uso normal) OU staff professor/master/secretaria (pré-visualização) para ferramentas de IA.
function autenticarAssistente(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ erro: 'Sessão não encontrada. Faça login.' });
  try {
    const dados = jwt.verify(token, JWT_SECRET);
    if (dados.perfil === 'responsavel') { req.responsavelId = dados.responsavel_id; req.responsavelNome = dados.nome; }
    else if (['professor','master','secretaria'].includes(dados.perfil)) { req.responsavelId = 'staff-' + (dados.id || dados.referencia_id || 'x'); req.responsavelNome = dados.nome; req.staff = true; }
    else return res.status(403).json({ erro: 'Acesso negado.' });
    next();
  } catch {
    return res.status(401).json({ erro: 'Sessão inválida ou expirada. Faça login novamente.' });
  }
}
async function alunosDoResponsavel(respId) {
  const r = await pool.query(
    `SELECT a.id, a.nome, a.cpf, a.codigo, a.data_nascimento,
            t.nome AS turma_nome, t.turno, n.nome AS nivel_nome, COALESCE(t.plataforma_modulo, n.plataforma_modulo) AS modulo_key, c.nome AS curso_nome,
            p.nome AS professor_nome,
            COALESCE(ep.status, 'nenhum') AS english_platform_status
     FROM aluno_responsavel ar
     JOIN alunos a ON a.id = ar.aluno_id
     LEFT JOIN LATERAL (
       SELECT m.id, m.turma_id
         FROM matriculas m JOIN turmas tt ON tt.id = m.turma_id
        WHERE m.aluno_id = a.id AND m.status = 'ativa'
        ORDER BY tt.semestre DESC, m.data_matricula DESC NULLS LAST, m.id DESC
        LIMIT 1
     ) m ON TRUE
     LEFT JOIN turmas t ON t.id = m.turma_id
     LEFT JOIN niveis n ON n.id = t.nivel_id
     LEFT JOIN cursos c ON c.id = n.curso_id
     LEFT JOIN professores p ON p.id = t.professor_id
     LEFT JOIN english_platform_acesso ep ON ep.aluno_id = a.id
     WHERE ar.responsavel_id = $1
     ORDER BY a.nome`, [respId]);
  return r.rows;
}

function obrigatorios(body, campos) {
  const faltando = campos.filter(c => body[c] === undefined || body[c] === null || body[c] === '');
  return faltando.length ? `Campos obrigatórios ausentes: ${faltando.join(', ')}` : null;
}

const soDigitos = (s) => String(s || '').replace(/\D/g, '');

// Validação matemática de CPF (dígitos verificadores)
function cpfValido(cpf) {
  cpf = soDigitos(cpf);
  if (cpf.length !== 11 || /^(\d)\1{10}$/.test(cpf)) return false;
  let s = 0;
  for (let i = 0; i < 9; i++) s += Number(cpf[i]) * (10 - i);
  if ((s * 10) % 11 % 10 !== Number(cpf[9])) return false;
  s = 0;
  for (let i = 0; i < 10; i++) s += Number(cpf[i]) * (11 - i);
  return (s * 10) % 11 % 10 === Number(cpf[10]);
}

// ---------- POST /auth/login ----------
app.post('/auth/login', limiterLogin, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['cpf', 'senha']);
    if (erro) return res.status(400).json({ erro });
    const cpf = soDigitos(req.body.cpf);
    const r = await pool.query(`SELECT * FROM usuarios WHERE cpf = $1`, [cpf]);
    const u = r.rows[0];
    if (!u || u.status !== 'ativo') return res.status(401).json({ erro: 'CPF ou senha inválidos.' });
    const ok = await bcrypt.compare(req.body.senha, u.senha_hash);
    if (!ok) return res.status(401).json({ erro: 'CPF ou senha inválidos.' });
    await pool.query(`UPDATE usuarios SET ultimo_acesso = NOW() WHERE id = $1`, [u.id]);
    const token = jwt.sign(
      { id: u.id, nome: u.nome, perfil: u.perfil, referencia_id: u.referencia_id },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    res.json({
      token,
      usuario: { id: u.id, nome: u.nome, perfil: u.perfil, senha_provisoria: u.senha_provisoria }
    });
  } catch (e) {
    console.error('Erro /auth/login:', e);
    res.status(500).json({ erro: 'Erro interno no login.' });
  }
});

// ---------- POST /auth/trocar-senha ----------
app.post('/auth/trocar-senha', autenticar, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['senha_atual', 'senha_nova']);
    if (erro) return res.status(400).json({ erro });
    if (String(req.body.senha_nova).length < 8) {
      return res.status(400).json({ erro: 'A nova senha deve ter ao menos 8 caracteres.' });
    }
    const r = await pool.query(`SELECT senha_hash FROM usuarios WHERE id = $1`, [req.usuario.id]);
    const ok = await bcrypt.compare(req.body.senha_atual, r.rows[0].senha_hash);
    if (!ok) return res.status(401).json({ erro: 'Senha atual incorreta.' });
    const hash = await bcrypt.hash(req.body.senha_nova, 10);
    await pool.query(`UPDATE usuarios SET senha_hash = $1, senha_provisoria = FALSE WHERE id = $2`, [hash, req.usuario.id]);
    res.json({ mensagem: 'Senha alterada com sucesso.' });
  } catch (e) {
    console.error('Erro /auth/trocar-senha:', e);
    res.status(500).json({ erro: 'Erro interno ao trocar senha.' });
  }
});

// ============================================================
// 3. CONFIGURAÇÕES
// ============================================================
app.get('/admin/configuracoes', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT chave, valor, descricao, atualizado_em FROM configuracoes ORDER BY chave`);
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET configuracoes:', e);
    res.status(500).json({ erro: 'Erro ao listar configurações.' });
  }
});

app.put('/admin/configuracoes/:chave', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    if (req.body.valor === undefined) return res.status(400).json({ erro: 'Campo "valor" é obrigatório.' });
    const r = await pool.query(
      `INSERT INTO configuracoes (chave, valor, atualizado_em, atualizado_por)
       VALUES ($1, $2, NOW(), $3)
       ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor, atualizado_em = NOW(), atualizado_por = EXCLUDED.atualizado_por
       RETURNING chave, valor`,
      [req.params.chave, JSON.stringify(req.body.valor), req.usuario.id]
    );
    res.json({ mensagem: 'Configuração atualizada.', configuracao: r.rows[0] });
  } catch (e) {
    console.error('Erro PUT configuracoes:', e);
    res.status(500).json({ erro: 'Erro ao atualizar configuração.' });
  }
});

async function marcarAtrasados() {
  await pool.query(`UPDATE contas_receber SET status='atrasada' WHERE status='pendente' AND vencimento < CURRENT_DATE`);
  await pool.query(`UPDATE contas_pagar SET status='atrasada' WHERE status='pendente' AND vencimento < CURRENT_DATE`);
}

async function getConfig(chave, padrao = null) {
  const r = await pool.query(`SELECT valor FROM configuracoes WHERE chave = $1`, [chave]);
  return r.rows.length ? r.rows[0].valor : padrao;
}

// ============================================================
// 4. CRUD — ALUNOS
// ============================================================
app.get('/admin/alunos', autenticar, somenteGestao, async (req, res) => {
  try {
    const { busca, status, modalidade } = req.query;
    const cond = [];
    const params = [];
    if (busca) { params.push(`%${busca}%`); cond.push(`(a.nome ILIKE $${params.length} OR a.cpf ILIKE $${params.length})`); }
    if (status) { params.push(status); cond.push(`a.status = $${params.length}`); }
    if (modalidade) { params.push(modalidade); cond.push(`a.modalidade = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(`SELECT a.* FROM alunos a ${where} ORDER BY a.nome`, params);
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET alunos:', e);
    res.status(500).json({ erro: 'Erro ao listar alunos.' });
  }
});

app.get('/admin/alunos/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const a = await pool.query(`SELECT * FROM alunos WHERE id = $1`, [req.params.id]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const resp = await pool.query(
      `SELECT ar.id AS vinculo_id, r.id, r.nome, r.cpf, r.whatsapp, r.email, ar.parentesco, ar.responsavel_financeiro
       FROM aluno_responsavel ar JOIN responsaveis r ON r.id = ar.responsavel_id
       WHERE ar.aluno_id = $1`, [req.params.id]
    );
    res.json({ ...a.rows[0], responsaveis: resp.rows });
  } catch (e) {
    console.error('Erro GET aluno:', e);
    res.status(500).json({ erro: 'Erro ao buscar aluno.' });
  }
});

app.post('/admin/alunos', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome', 'modalidade']);
    if (erro) return res.status(400).json({ erro });
    const { nome, data_nascimento, email, whatsapp, modalidade, observacoes } = req.body;
    const cpf = req.body.cpf ? soDigitos(req.body.cpf) : null;
    if (cpf && !cpfValido(cpf)) return res.status(400).json({ erro: 'CPF do aluno inválido — confira os dígitos.' });

    // Desconto fixo em R$ na mensalidade (apenas Pagante Parcial; bolsista é isento; taxa de matrícula nunca tem desconto)
    let desconto = Number(req.body.desconto_valor || 0);
    if (modalidade !== 'pagante_parcial' || isNaN(desconto) || desconto < 0) desconto = 0;

    const r = await pool.query(
      `INSERT INTO alunos (nome, data_nascimento, email, cpf, whatsapp, modalidade, desconto_valor, observacoes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [nome, data_nascimento || null, email || null, cpf, whatsapp || null, modalidade, desconto, observacoes || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe aluno com este CPF.' });
    console.error('Erro POST aluno:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar aluno.' });
  }
});

app.put('/admin/alunos/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM alunos WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const a = atual.rows[0];
    const modalidade = req.body.modalidade || a.modalidade;
    let desconto = req.body.desconto_valor !== undefined ? Number(req.body.desconto_valor) : Number(a.desconto_valor || 0);
    if (modalidade !== 'pagante_parcial' || isNaN(desconto) || desconto < 0) desconto = 0;
    if (req.body.cpf !== undefined && soDigitos(req.body.cpf) && !cpfValido(soDigitos(req.body.cpf))) {
      return res.status(400).json({ erro: 'CPF do aluno inválido — confira os dígitos.' });
    }
    const r = await pool.query(
      `UPDATE alunos SET nome=$1, data_nascimento=$2, email=$3, cpf=$4, whatsapp=$5, status=$6, modalidade=$7, desconto_valor=$8, observacoes=$9
       WHERE id=$10 RETURNING *`,
      [
        req.body.nome ?? a.nome,
        req.body.data_nascimento ?? a.data_nascimento,
        req.body.email ?? a.email,
        req.body.cpf !== undefined ? soDigitos(req.body.cpf) : a.cpf,
        req.body.whatsapp ?? a.whatsapp,
        req.body.status ?? a.status,
        modalidade, desconto,
        req.body.observacoes ?? a.observacoes,
        req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe aluno com este CPF.' });
    console.error('Erro PUT aluno:', e);
    res.status(500).json({ erro: 'Erro ao atualizar aluno.' });
  }
});

// Prévia da inativação: o que o aluno tem hoje (para o diálogo mostrar antes de confirmar).
app.get('/admin/alunos/:id/inativar-previa', autenticar, somenteGestao, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const a = await pool.query(`SELECT nome, status FROM alunos WHERE id = $1`, [id]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const mat = await pool.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE aluno_id = $1 AND status IN ('ativa','trancada')`, [id]);
    const fin = await pool.query(`SELECT COUNT(*)::int AS abertas, COALESCE(SUM(valor_final),0)::numeric AS total FROM contas_receber WHERE aluno_id = $1 AND status IN ('pendente','atrasada')`, [id]);
    res.json({ nome: a.rows[0].nome, status: a.rows[0].status, matriculasAtivas: mat.rows[0].n, financeiroAberto: fin.rows[0].abertas, valorAberto: Number(fin.rows[0].total) });
  } catch (e) { console.error('Erro prévia inativar:', e); res.status(500).json({ erro: 'Erro ao consultar a prévia.' }); }
});
// Inativar aluno com efeitos opcionais (turma e financeiro), tudo numa transação.
//   body: { removerDaTurma: bool, financeiro: 'manter' | 'cancelar' | 'excluir' }
//   Regras: matrícula ativa/trancada -> 'cancelada' (preserva histórico).
//           financeiro só afeta parcelas EM ABERTO (pendente/atrasada); pagas nunca são tocadas.
app.post('/admin/alunos/:id/inativar', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    const removerDaTurma = (req.body && (req.body.removerDaTurma === true || req.body.removerDaTurma === 'true'));
    const financeiro = (req.body && ['manter','cancelar','excluir'].includes(req.body.financeiro)) ? req.body.financeiro : 'manter';
    const a = await client.query(`SELECT nome FROM alunos WHERE id = $1`, [id]);
    if (!a.rows.length) { client.release(); return res.status(404).json({ erro: 'Aluno não encontrado.' }); }
    await client.query('BEGIN');
    await client.query(`UPDATE alunos SET status = 'inativo' WHERE id = $1`, [id]);
    let matriculasCanceladas = 0, financeiroCancelado = 0, financeiroExcluido = 0;
    if (removerDaTurma) {
      const m = await client.query(`UPDATE matriculas SET status = 'cancelada' WHERE aluno_id = $1 AND status IN ('ativa','trancada')`, [id]);
      matriculasCanceladas = m.rowCount;
    }
    if (financeiro === 'cancelar') {
      const f = await client.query(`UPDATE contas_receber SET status = 'cancelada' WHERE aluno_id = $1 AND status IN ('pendente','atrasada')`, [id]);
      financeiroCancelado = f.rowCount;
    } else if (financeiro === 'excluir') {
      const f = await client.query(`DELETE FROM contas_receber WHERE aluno_id = $1 AND status IN ('pendente','atrasada')`, [id]);
      financeiroExcluido = f.rowCount;
    }
    await client.query('COMMIT');
    res.json({ ok: true, aluno: a.rows[0].nome, removerDaTurma, financeiro, matriculasCanceladas, financeiroCancelado, financeiroExcluido });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('Erro inativar aluno:', e);
    res.status(500).json({ erro: 'Erro ao inativar o aluno.' });
  } finally { client.release(); }
});
app.delete('/admin/alunos/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const m = await pool.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE aluno_id = $1`, [req.params.id]);
    if (m.rows[0].n > 0) {
      return res.status(409).json({ erro: 'Aluno possui matrículas registradas. Para preservar o histórico, altere o status para "inativo" em vez de excluir.' });
    }
    const r = await pool.query(`DELETE FROM alunos WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    res.json({ mensagem: 'Aluno excluído.' });
  } catch (e) {
    console.error('Erro DELETE aluno:', e);
    res.status(500).json({ erro: 'Erro ao excluir aluno.' });
  }
});

// ---------- Vínculo aluno ↔ responsável ----------
app.post('/admin/alunos/:id/responsaveis', autenticar, somenteGestao, async (req, res) => {
  try {
    // Aceita responsavel_id (vínculo direto) OU dados do responsável (nome + cpf),
    // com upsert por CPF: se já existe, atualiza contato e apenas vincula.
    let respId = req.body.responsavel_id || null;
    if (!respId) {
      const erro = obrigatorios(req.body, ['nome', 'cpf']);
      if (erro) return res.status(400).json({ erro });
      const cpf = soDigitos(req.body.cpf);
      if (!cpfValido(cpf)) return res.status(400).json({ erro: 'CPF do responsável inválido — confira os dígitos.' });
      const existe = await pool.query(`SELECT id FROM responsaveis WHERE cpf = $1`, [cpf]);
      if (existe.rows.length) {
        respId = existe.rows[0].id;
        await pool.query(
          `UPDATE responsaveis SET nome=$1, email=COALESCE(NULLIF($2,''), email), whatsapp=COALESCE(NULLIF($3,''), whatsapp) WHERE id=$4`,
          [req.body.nome, req.body.email || '', req.body.whatsapp || '', respId]
        );
      } else {
        const novo = await pool.query(
          `INSERT INTO responsaveis (nome, cpf, email, whatsapp) VALUES ($1,$2,$3,$4) RETURNING id`,
          [req.body.nome, cpf, req.body.email || null, req.body.whatsapp || null]
        );
        respId = novo.rows[0].id;
      }
    }
    const r = await pool.query(
      `INSERT INTO aluno_responsavel (aluno_id, responsavel_id, parentesco, responsavel_financeiro)
       VALUES ($1,$2,$3,$4) RETURNING *`,
      [req.params.id, respId, req.body.parentesco || null, !!req.body.responsavel_financeiro]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Este responsável já está vinculado ao aluno.' });
    if (e.code === '23503') return res.status(400).json({ erro: 'Aluno ou responsável inexistente.' });
    console.error('Erro vínculo responsável:', e);
    res.status(500).json({ erro: 'Erro ao vincular responsável.' });
  }
});

app.delete('/admin/alunos/:id/responsaveis/:vinculoId', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `DELETE FROM aluno_responsavel WHERE id = $1 AND aluno_id = $2 RETURNING id`,
      [req.params.vinculoId, req.params.id]
    );
    if (!r.rows.length) return res.status(404).json({ erro: 'Vínculo não encontrado.' });
    res.json({ mensagem: 'Vínculo removido.' });
  } catch (e) {
    console.error('Erro remover vínculo:', e);
    res.status(500).json({ erro: 'Erro ao remover vínculo.' });
  }
});

app.put('/admin/alunos/:id/responsaveis/:vinculoId', autenticar, somenteGestao, async (req, res) => {
  try {
    const pagante = !!req.body.responsavel_financeiro;
    if (pagante) {
      await pool.query(`UPDATE aluno_responsavel SET responsavel_financeiro = FALSE WHERE aluno_id = $1 AND id <> $2`, [req.params.id, req.params.vinculoId]);
    }
    const r = await pool.query(
      `UPDATE aluno_responsavel SET parentesco = $1, responsavel_financeiro = $2 WHERE id = $3 AND aluno_id = $4 RETURNING *`,
      [req.body.parentesco || null, pagante, req.params.vinculoId, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Vínculo não encontrado.' });
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro atualizar vínculo:', e); res.status(500).json({ erro: 'Erro ao atualizar o vínculo.' }); }
});

// ============================================================
// 5. CRUD — RESPONSÁVEIS
// ============================================================
app.get('/admin/responsaveis', autenticar, somenteGestao, async (req, res) => {
  try {
    const { busca } = req.query;
    const params = [];
    let where = '';
    if (busca) { params.push(`%${busca}%`); where = `WHERE nome ILIKE $1 OR cpf ILIKE $1`; }
    // Nunca devolver senha_hash ao frontend — apenas se o acesso ao portal já foi criado
    const r = await pool.query(
      `SELECT id, nome, cpf, email, whatsapp, (senha_hash IS NOT NULL) AS cadastrado
       FROM responsaveis ${where} ORDER BY nome`, params);
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET responsaveis:', e);
    res.status(500).json({ erro: 'Erro ao listar responsáveis.' });
  }
});

app.post('/admin/responsaveis', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome', 'cpf']);
    if (erro) return res.status(400).json({ erro });
    if (!cpfValido(soDigitos(req.body.cpf))) return res.status(400).json({ erro: 'CPF do responsável inválido — confira os dígitos.' });
    const r = await pool.query(
      `INSERT INTO responsaveis (nome, cpf, email, whatsapp) VALUES ($1,$2,$3,$4) RETURNING *`,
      [req.body.nome, soDigitos(req.body.cpf), req.body.email || null, req.body.whatsapp || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe responsável com este CPF.' });
    console.error('Erro POST responsavel:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar responsável.' });
  }
});

app.put('/admin/responsaveis/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM responsaveis WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Responsável não encontrado.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE responsaveis SET nome=$1, cpf=$2, email=$3, whatsapp=$4 WHERE id=$5 RETURNING *`,
      [
        req.body.nome ?? x.nome,
        req.body.cpf !== undefined ? soDigitos(req.body.cpf) : x.cpf,
        req.body.email ?? x.email,
        req.body.whatsapp ?? x.whatsapp,
        req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe responsável com este CPF.' });
    console.error('Erro PUT responsavel:', e);
    res.status(500).json({ erro: 'Erro ao atualizar responsável.' });
  }
});

// Redefinir acesso: apaga a senha para o responsável refazer o primeiro acesso
app.post('/admin/responsaveis/:id/redefinir-acesso', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `UPDATE responsaveis SET senha_hash = NULL WHERE id = $1 RETURNING nome, cpf`, [Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Responsável não encontrado.' });
    console.log(`Acesso ao Portal redefinido: responsável ${r.rows[0].nome} por usuário ${req.usuario.id}`);
    res.json({ ok: true, nome: r.rows[0].nome });
  } catch (e) { console.error('Erro redefinir acesso:', e); res.status(500).json({ erro: 'Erro ao redefinir o acesso.' }); }
});

app.delete('/admin/responsaveis/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM responsaveis WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Responsável não encontrado.' });
    res.json({ mensagem: 'Responsável excluído (vínculos com alunos removidos automaticamente).' });
  } catch (e) {
    console.error('Erro DELETE responsavel:', e);
    res.status(500).json({ erro: 'Erro ao excluir responsável.' });
  }
});

// ============================================================
// 6. CRUD — PROFESSORES
// ============================================================
app.get('/admin/professores', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT * FROM professores ORDER BY nome`);
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET professores:', e);
    res.status(500).json({ erro: 'Erro ao listar professores.' });
  }
});

app.post('/admin/professores', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome']);
    if (erro) return res.status(400).json({ erro });
    const r = await pool.query(
      `INSERT INTO professores (nome, cpf, email, formacao, whatsapp, data_nascimento, data_ingresso, pix_tipo, pix_chave) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [req.body.nome, req.body.cpf || null, req.body.email || null, req.body.formacao || null, req.body.whatsapp || null, req.body.data_nascimento || null, req.body.data_ingresso || null, req.body.pix_tipo || null, req.body.pix_chave || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    console.error('Erro POST professor:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar professor.' });
  }
});

app.put('/admin/professores/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM professores WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE professores SET nome=$1, cpf=$2, email=$3, formacao=$4, whatsapp=$5, data_nascimento=$6, data_ingresso=$7, status=$8, pix_tipo=$9, pix_chave=$10 WHERE id=$11 RETURNING *`,
      [
        req.body.nome ?? x.nome, req.body.cpf ?? x.cpf, req.body.email ?? x.email, req.body.formacao ?? x.formacao,
        req.body.whatsapp ?? x.whatsapp, req.body.data_nascimento ?? x.data_nascimento,
        req.body.data_ingresso ?? x.data_ingresso, req.body.status ?? x.status,
        req.body.pix_tipo ?? x.pix_tipo, req.body.pix_chave ?? x.pix_chave, req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    console.error('Erro PUT professor:', e);
    res.status(500).json({ erro: 'Erro ao atualizar professor.' });
  }
});

app.get('/admin/professores/:id/excluir-previa', autenticar, somenteGestao, async (req, res) => {
  try {
    const p = await pool.query(`SELECT nome FROM professores WHERE id = $1`, [req.params.id]);
    if (!p.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    const t = await pool.query(`SELECT id, nome FROM turmas WHERE professor_id = $1 ORDER BY nome`, [req.params.id]);
    res.json({ nome: p.rows[0].nome, turmas: t.rows.length, listaTurmas: t.rows });
  } catch (e) { console.error('Erro prévia excluir professor:', e); res.status(500).json({ erro: 'Erro ao consultar a prévia.' }); }
});
app.delete('/admin/professores/:id', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    const modo = (req.body && req.body.turmas) || '';
    const novo = req.body && Number(req.body.novo_professor_id);
    const t = await client.query(`SELECT COUNT(*)::int AS n FROM turmas WHERE professor_id = $1`, [id]);
    if (t.rows[0].n > 0) {
      if (modo === 'reatribuir') {
        if (!novo) { client.release(); return res.status(400).json({ erro: 'Escolha o professor que assumirá as turmas.' }); }
        const ok = await client.query(`SELECT 1 FROM professores WHERE id = $1`, [novo]);
        if (!ok.rows.length) { client.release(); return res.status(400).json({ erro: 'Professor de destino inválido.' }); }
      } else if (modo !== 'limpar') {
        client.release();
        return res.status(409).json({ erro: 'Professor vinculado a turmas. Reatribua a outro professor, deixe as turmas sem professor, ou inative em vez de excluir.' });
      }
    }
    await client.query('BEGIN');
    if (t.rows[0].n > 0) {
      if (modo === 'reatribuir') await client.query(`UPDATE turmas SET professor_id = $1 WHERE professor_id = $2`, [novo, id]);
      else await client.query(`UPDATE turmas SET professor_id = NULL WHERE professor_id = $1`, [id]);
    }
    const r = await client.query(`DELETE FROM professores WHERE id = $1 RETURNING id`, [id]);
    await client.query('COMMIT'); client.release();
    if (!r.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    res.json({ mensagem: 'Professor excluído.' });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    client.release();
    console.error('Erro DELETE professor:', e);
    res.status(500).json({ erro: 'Erro ao excluir professor.' });
  }
});

// ============================================================
// 7. CRUD — CURSOS E NÍVEIS
// ============================================================
app.get('/admin/cursos', autenticar, somenteGestao, async (req, res) => {
  try {
    const cursos = await pool.query(`SELECT * FROM cursos ORDER BY nome`);
    const niveis = await pool.query(`SELECT * FROM niveis ORDER BY curso_id, ordem`);
    res.json(cursos.rows.map(c => ({ ...c, niveis: niveis.rows.filter(n => n.curso_id === c.id) })));
  } catch (e) {
    console.error('Erro GET cursos:', e);
    res.status(500).json({ erro: 'Erro ao listar cursos.' });
  }
});

app.post('/admin/cursos', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome']);
    if (erro) return res.status(400).json({ erro });
    const r = await pool.query(`INSERT INTO cursos (nome) VALUES ($1) RETURNING *`, [req.body.nome]);
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe curso com este nome.' });
    console.error('Erro POST curso:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar curso.' });
  }
});

app.post('/admin/niveis', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['curso_id', 'nome', 'ordem']);
    if (erro) return res.status(400).json({ erro });
    const r = await pool.query(
      `INSERT INTO niveis (curso_id, nome, ordem, carga_horaria, plataforma_modulo) VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [req.body.curso_id, req.body.nome, req.body.ordem, req.body.carga_horaria || null, req.body.plataforma_modulo || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe nível com este nome neste curso.' });
    if (e.code === '23503') return res.status(400).json({ erro: 'Curso inexistente.' });
    console.error('Erro POST nivel:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar nível.' });
  }
});

app.put('/admin/niveis/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM niveis WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Nível não encontrado.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE niveis SET nome=$1, ordem=$2, carga_horaria=$3, plataforma_modulo=$4 WHERE id=$5 RETURNING *`,
      [req.body.nome ?? x.nome, req.body.ordem ?? x.ordem, req.body.carga_horaria ?? x.carga_horaria, req.body.plataforma_modulo ?? x.plataforma_modulo, req.params.id]
    );
    res.json(r.rows[0]);
  } catch (e) {
    console.error('Erro PUT nivel:', e);
    res.status(500).json({ erro: 'Erro ao atualizar nível.' });
  }
});

app.delete('/admin/niveis/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const t = await pool.query(`SELECT COUNT(*)::int AS n FROM turmas WHERE nivel_id = $1`, [req.params.id]);
    if (t.rows[0].n > 0) return res.status(409).json({ erro: 'Nível vinculado a turmas existentes. Exclusão bloqueada para preservar o histórico.' });
    const r = await pool.query(`DELETE FROM niveis WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Nível não encontrado.' });
    res.json({ mensagem: 'Nível excluído.' });
  } catch (e) {
    console.error('Erro DELETE nivel:', e);
    res.status(500).json({ erro: 'Erro ao excluir nível.' });
  }
});

// ============================================================
// 8. CRUD — TURMAS
// ============================================================
// Folha física de chamada por professor: turmas, alunos ativos e sábados letivos do calendário
app.get('/admin/professores/:id/folha-chamada', autenticar, somenteGestao, async (req, res) => {
  try {
    const profId = Number(req.params.id);
    const semestre = req.query.semestre || await getConfig('semestre_vigente', '2026.2');
    const prof = await pool.query(`SELECT nome, codigo FROM professores WHERE id = $1`, [profId]);
    if (!prof.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    const inst = (await getConfig('dados_instituicao', {})) || {};

    const turmasQ = await pool.query(
      `SELECT t.id, t.nome, t.turno, t.horario, n.nome AS nivel_nome
         FROM turmas t JOIN niveis n ON n.id = t.nivel_id
        WHERE t.professor_id = $1 AND t.semestre = $2 AND t.status <> 'encerrada'
        ORDER BY t.turno, t.nome`, [profId, semestre]);
    const turmas = [];
    for (const t of turmasQ.rows) {
      const al = await pool.query(
        `SELECT a.nome FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
          WHERE m.turma_id = $1 AND m.status = 'ativa' ORDER BY a.nome`, [t.id]);
      turmas.push({ nome: t.nome, turno: t.turno, horario: t.horario, nivel_nome: t.nivel_nome, alunos: al.rows.map(r => r.nome) });
    }

    // Dias de aula do semestre (exclui rematrícula, que é do semestre seguinte)
    const cal = await pool.query(
      `SELECT to_char(data, 'YYYY-MM-DD') AS data, titulo, modalidade
         FROM calendario
        WHERE semestre = $1 AND titulo NOT ILIKE '%rematr%'
        ORDER BY data`, [semestre]);

    res.json({
      professor: prof.rows[0],
      semestre,
      instituicao: { nome: inst.nome || 'CEMIC — Centro Maranhense de Idiomas e Culturas', cnpj: inst.cnpj || '' },
      sabados: cal.rows,
      turmas
    });
  } catch (e) { console.error('Erro folha de chamada:', e); res.status(500).json({ erro: 'Erro ao montar a folha de chamada.' }); }
});

app.get('/admin/turmas/:id/entrega-livros', autenticar, somenteGestao, async (req, res) => {
  try {
    const turmaId = Number(req.params.id);
    const inst = (await getConfig('dados_instituicao', {})) || {};
    const t = await pool.query(
      `SELECT t.nome AS turma_nome, t.turno, t.horario, t.semestre,
              n.nome AS nivel_nome, n.plataforma_modulo AS modulo_key,
              c.nome AS curso_nome, p.nome AS professor_nome
         FROM turmas t
         JOIN niveis n ON n.id = t.nivel_id
         JOIN cursos c ON c.id = n.curso_id
         LEFT JOIN professores p ON p.id = t.professor_id
        WHERE t.id = $1`, [turmaId]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const al = await pool.query(
      `SELECT m.id AS matricula_id, a.nome, to_char(m.data_matricula, 'DD/MM/YYYY') AS data_matricula,
              (el.matricula_id IS NOT NULL) AS entregue, to_char(el.data_entrega, 'DD/MM/YYYY') AS data_entrega
         FROM matriculas m
         JOIN alunos a ON a.id = m.aluno_id
         LEFT JOIN entrega_livros el ON el.matricula_id = m.id
        WHERE m.turma_id = $1 AND m.status = 'ativa'
        ORDER BY a.nome`, [turmaId]);
    res.json({
      instituicao: { nome: inst.nome || 'CEMIC — Centro Maranhense de Idiomas e Culturas', cnpj: inst.cnpj || '' },
      turma: t.rows[0],
      alunos: al.rows
    });
  } catch (e) { console.error('Erro entrega de livros:', e); res.status(500).json({ erro: 'Erro ao montar o relatório de entrega de livro.' }); }
});

app.post('/admin/matriculas/:id/entrega-livro', autenticar, somenteGestao, async (req, res) => {
  try {
    const matId = Number(req.params.id);
    const entregue = req.body.entregue !== false;
    const mr = await pool.query(`SELECT id FROM matriculas WHERE id = $1`, [matId]);
    if (!mr.rows.length) return res.status(404).json({ erro: 'Matrícula não encontrada.' });
    if (entregue) {
      const quem = (req.usuario && req.usuario.nome) ? String(req.usuario.nome).slice(0, 80) : null;
      await pool.query(
        `INSERT INTO entrega_livros (matricula_id, data_entrega, entregue_por)
         VALUES ($1, CURRENT_DATE, $2)
         ON CONFLICT (matricula_id) DO UPDATE SET data_entrega = CURRENT_DATE, entregue_por = EXCLUDED.entregue_por`,
        [matId, quem]);
    } else {
      await pool.query(`DELETE FROM entrega_livros WHERE matricula_id = $1`, [matId]);
    }
    res.json({ ok: true, entregue });
  } catch (e) { console.error('Erro registrar entrega de livro:', e); res.status(500).json({ erro: 'Erro ao registrar a entrega.' }); }
});

app.get('/admin/turmas', autenticar, somenteGestao, async (req, res) => {
  try {
    const { semestre, status } = req.query;
    const cond = []; const params = [];
    if (semestre) { params.push(semestre); cond.push(`t.semestre = $${params.length}`); }
    if (status) { params.push(status); cond.push(`t.status = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT t.*, n.nome AS nivel_nome, c.nome AS curso_nome, p.nome AS professor_nome,
              (SELECT COUNT(*)::int FROM matriculas m WHERE m.turma_id = t.id AND m.status = 'ativa') AS matriculados
       FROM turmas t
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
       LEFT JOIN professores p ON p.id = t.professor_id
       ${where}
       ORDER BY t.semestre DESC, c.nome, n.ordem, t.nome`, params
    );
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET turmas:', e);
    res.status(500).json({ erro: 'Erro ao listar turmas.' });
  }
});

app.post('/admin/turmas', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nivel_id', 'nome', 'semestre']);
    if (erro) return res.status(400).json({ erro });
    let capacidade = req.body.capacidade;
    if (capacidade === undefined || capacidade === null || capacidade === '') {
      capacidade = (await getConfig('capacidade_padrao_turma', 15)) || 15;
    }
    const r = await pool.query(
      `INSERT INTO turmas (nivel_id, nome, semestre, turno, horario, professor_id, capacidade, plataforma_modulo)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [req.body.nivel_id, req.body.nome, req.body.semestre, req.body.turno || null,
       req.body.horario || null, req.body.professor_id || null, Number(capacidade), req.body.plataforma_modulo || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe turma com este nome neste semestre.' });
    if (e.code === '23503') return res.status(400).json({ erro: 'Nível ou professor inexistente.' });
    console.error('Erro POST turma:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar turma.' });
  }
});

app.put('/admin/turmas/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM turmas WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE turmas SET nivel_id=$1, nome=$2, semestre=$3, turno=$4, horario=$5, professor_id=$6, capacidade=$7, status=$8, plataforma_modulo=$9
       WHERE id=$10 RETURNING *`,
      [
        req.body.nivel_id ?? x.nivel_id, req.body.nome ?? x.nome, req.body.semestre ?? x.semestre,
        req.body.turno ?? x.turno, req.body.horario ?? x.horario,
        req.body.professor_id !== undefined ? req.body.professor_id : x.professor_id,
        req.body.capacidade ?? x.capacidade, req.body.status ?? x.status,
        req.body.plataforma_modulo !== undefined ? req.body.plataforma_modulo : x.plataforma_modulo, req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe turma com este nome neste semestre.' });
    console.error('Erro PUT turma:', e);
    res.status(500).json({ erro: 'Erro ao atualizar turma.' });
  }
});

app.post('/admin/turmas/padronizar-horarios', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const PADRAO = {
      Matutino: '8h às 11h45',
      Vespertino: '13h30 às 17h15',
      Noturno: '19h20 às 21h30'
    };
    // sobrescrever=false (padrão): só ajusta turmas cujo horário está vazio ou diferente do padrão do turno.
    // sobrescrever=true: força o padrão em todas as turmas ativas com turno reconhecido.
    const somenteVazias = req.body.somente_vazias === true;
    const cond = somenteVazias ? "AND (horario IS NULL OR horario = '')" : '';
    let total = 0;
    for (const [turno, horario] of Object.entries(PADRAO)) {
      const r = await pool.query(
        `UPDATE turmas SET horario = $1
         WHERE turno = $2 AND status <> 'encerrada' AND (horario IS DISTINCT FROM $1) ${cond}`,
        [horario, turno]);
      total += r.rowCount;
    }
    console.log(`Horários padronizados em ${total} turma(s) por ${req.usuario.nome}`);
    res.json({ atualizadas: total });
  } catch (e) { console.error('Erro padronizar horários:', e); res.status(500).json({ erro: 'Erro ao padronizar horários.' }); }
});

app.delete('/admin/turmas/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const m = await pool.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE turma_id = $1`, [req.params.id]);
    if (m.rows[0].n > 0) return res.status(409).json({ erro: 'Turma possui matrículas. Altere o status para "encerrada" em vez de excluir.' });
    const r = await pool.query(`DELETE FROM turmas WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    res.json({ mensagem: 'Turma excluída.' });
  } catch (e) {
    console.error('Erro DELETE turma:', e);
    res.status(500).json({ erro: 'Erro ao excluir turma.' });
  }
});

// ============================================================
// 8B. MATRÍCULAS (Fase 2) — vaga validada, valores congelados,
//     mensalidades geradas automaticamente (R$ 0 para bolsistas)
// ============================================================
app.get('/admin/turmas/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const t = await pool.query(
      `SELECT t.*, n.nome AS nivel_nome, c.nome AS curso_nome, p.nome AS professor_nome
       FROM turmas t JOIN niveis n ON n.id = t.nivel_id JOIN cursos c ON c.id = n.curso_id
       LEFT JOIN professores p ON p.id = t.professor_id WHERE t.id = $1`, [req.params.id]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const m = await pool.query(
      `SELECT m.*, a.nome AS aluno_nome, a.modalidade
       FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
       WHERE m.turma_id = $1 ORDER BY a.nome`, [req.params.id]);
    res.json({ ...t.rows[0], matriculas: m.rows });
  } catch (e) { console.error('Erro GET turma:', e); res.status(500).json({ erro: 'Erro ao buscar turma.' }); }
});

app.get('/admin/matriculas', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = []; const params = [];
    if (req.query.aluno_id) { params.push(req.query.aluno_id); cond.push(`m.aluno_id = $${params.length}`); }
    if (req.query.turma_id) { params.push(req.query.turma_id); cond.push(`m.turma_id = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT m.*, a.nome AS aluno_nome, a.data_nascimento AS aluno_nascimento, t.nome AS turma_nome, t.semestre, t.turno, t.horario,
              n.nome AS nivel_nome, c.nome AS curso_nome
       FROM matriculas m
       JOIN alunos a ON a.id = m.aluno_id
       JOIN turmas t ON t.id = m.turma_id
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
       ${where} ORDER BY t.semestre DESC, a.nome`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET matriculas:', e); res.status(500).json({ erro: 'Erro ao listar matrículas.' }); }
});

app.delete('/admin/contas-receber/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM contas_receber WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Parcela não encontrada.' });
    res.json({ mensagem: 'Parcela excluída.' });
  } catch (e) { console.error('Erro DELETE contas-receber:', e); res.status(500).json({ erro: 'Erro ao excluir a parcela.' }); }
});

app.get('/admin/turmas/:id/encerrar-previa', autenticar, somenteGestao, async (req, res) => {
  try {
    const t = await pool.query(`SELECT nome FROM turmas WHERE id = $1`, [req.params.id]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const m = await pool.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE turma_id = $1 AND status = 'ativa'`, [req.params.id]);
    const f = await pool.query(`SELECT COUNT(*)::int AS abertas, COALESCE(SUM(valor_final),0)::numeric AS total FROM contas_receber WHERE status IN ('pendente','atrasada') AND matricula_id IN (SELECT id FROM matriculas WHERE turma_id = $1)`, [req.params.id]);
    res.json({ nome: t.rows[0].nome, matriculasAtivas: m.rows[0].n, financeiroAberto: f.rows[0].abertas, valorAberto: Number(f.rows[0].total) });
  } catch (e) { console.error('Erro prévia encerrar:', e); res.status(500).json({ erro: 'Erro ao consultar a prévia.' }); }
});
app.post('/admin/turmas/:id/encerrar', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const financeiro = (req.body && req.body.financeiro === 'cancelar') ? 'cancelar' : 'manter';
    await client.query('BEGIN');
    const t = await client.query(`UPDATE turmas SET status='encerrada' WHERE id = $1 RETURNING id, nome`, [req.params.id]);
    if (!t.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Turma não encontrada.' }); }
    const m = await client.query(`UPDATE matriculas SET status='concluida' WHERE turma_id = $1 AND status = 'ativa' RETURNING id`, [req.params.id]);
    let financeiroCancelado = 0;
    if (financeiro === 'cancelar') {
      const f = await client.query(`UPDATE contas_receber SET status='cancelada' WHERE status IN ('pendente','atrasada') AND matricula_id IN (SELECT id FROM matriculas WHERE turma_id = $1)`, [req.params.id]);
      financeiroCancelado = f.rowCount;
    }
    await client.query('COMMIT'); client.release();
    res.json({ mensagem: 'Turma encerrada.', matriculas_concluidas: m.rows.length, financeiro_cancelado: financeiroCancelado });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch {}
    client.release();
    console.error('Erro encerrar turma:', e);
    res.status(500).json({ erro: 'Erro ao encerrar a turma.' });
  }
});

app.post('/admin/matriculas', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const erro = obrigatorios(req.body, ['aluno_id', 'turma_id']);
    if (erro) { client.release(); return res.status(400).json({ erro }); }

    await client.query('BEGIN');
    const tq = await client.query(
      `SELECT t.*, n.nome AS nivel_nome, c.nome AS curso_nome
       FROM turmas t JOIN niveis n ON n.id = t.nivel_id JOIN cursos c ON c.id = n.curso_id
       WHERE t.id = $1 FOR UPDATE OF t`, [req.body.turma_id]);
    if (!tq.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Turma não encontrada.' }); }
    const turma = tq.rows[0];
    if (turma.status === 'encerrada') { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'Turma encerrada não recebe matrículas.' }); }

    const aq = await client.query(`SELECT * FROM alunos WHERE id = $1`, [req.body.aluno_id]);
    if (!aq.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Aluno não encontrado.' }); }
    const aluno = aq.rows[0];
    if (aluno.status !== 'ativo') { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'Aluno inativo não pode ser matriculado. Reative o cadastro primeiro.' }); }

    const dupq = await client.query(`SELECT 1 FROM matriculas WHERE aluno_id = $1 AND turma_id = $2 AND status IN ('ativa','trancada')`, [aluno.id, turma.id]);
    if (dupq.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'O aluno já possui matrícula ativa nesta turma.' }); }

    // Um aluno não pode estar em duas turmas ao mesmo tempo
    const outraq = await client.query(
      `SELECT t.nome AS turma_nome FROM matriculas m JOIN turmas t ON t.id = m.turma_id
        WHERE m.aluno_id = $1 AND m.turma_id <> $2 AND m.status IN ('ativa','trancada')
        ORDER BY m.data_matricula DESC LIMIT 1`, [aluno.id, turma.id]);
    if (outraq.rows.length) {
      await client.query('ROLLBACK'); client.release();
      return res.status(409).json({ erro: `Este aluno já está matriculado na turma "${outraq.rows[0].turma_nome}". Um aluno não pode estar em duas turmas ao mesmo tempo — encerre ou transfira a matrícula atual antes.` });
    }

    const ocup = await client.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE turma_id = $1 AND status = 'ativa'`, [turma.id]);
    if (ocup.rows[0].n >= turma.capacidade) {
      await client.query('ROLLBACK'); client.release();
      return res.status(409).json({ erro: `Turma lotada — capacidade de ${turma.capacidade} alunos atingida.` });
    }

    const bolsista = aluno.modalidade === 'bolsista';
    // Bolsista IEMA e Desconto Especial: isentos de mensalidade e taxa de matrícula, mas pagam a Plataforma
    const isentoMensTaxa = aluno.modalidade === 'bolsista_iema' || aluno.modalidade === 'desconto_especial';
    const hoje = new Date();
    const diaVenc = Math.min(Number(await getConfig('dia_vencimento', 10)) || 10, 28);

    // Esquema de lançamento financeiro escolhido no ato:
    // '1' = 1º semestre (fev–jun) · '2' = 2º semestre (ago–dez) · 'sem' = sem financeiro (bolsista)
    let semLanc = String(req.body.semestre_lancamento || '').trim();
    if (!['1', '2', 'sem'].includes(semLanc)) {
      semLanc = (bolsista || isentoMensTaxa) ? 'sem' : (String(turma.semestre || '').endsWith('.1') ? '1' : '2');
    }
    const anoBase = parseInt(String(turma.semestre || '').split('.')[0], 10) || hoje.getFullYear();
    const mesesSem = semLanc === '1' ? [1, 2, 3, 4, 5] : semLanc === '2' ? [7, 8, 9, 10, 11] : [];

    // Valor da mensalidade (necessário apenas quando há lançamento de parcelas)
    const tabela = (await getConfig('mensalidades', {})) || {};
    const valor = Number(tabela[turma.curso_nome] || 0);
    if (mesesSem.length && !valor) {
      await client.query('ROLLBACK'); client.release();
      return res.status(400).json({ erro: `Defina o valor da mensalidade do curso ${turma.curso_nome} em Configurações antes de matricular.` });
    }
    const descontoAluno = Number(aluno.desconto_valor || 0);
    const vDesc = bolsista ? valor : +Math.min(descontoAluno, valor).toFixed(2);
    const vFinal = +(valor - vDesc).toFixed(2);

    // Taxa de matrícula: geral, paga sempre no ato (bolsista também paga)
    const taxa = isentoMensTaxa ? 0 : (req.body.taxa_matricula !== undefined
      ? Number(req.body.taxa_matricula) || 0
      : Number(await getConfig('taxa_matricula', 0)) || 0);
    const formaTaxa = String(req.body.forma_pagamento_taxa || '').trim();
    if (taxa > 0 && !formaTaxa) {
      await client.query('ROLLBACK'); client.release();
      return res.status(400).json({ erro: 'A taxa de matrícula é paga no ato — informe a forma de pagamento.' });
    }

    const mIns = await client.query(
      `INSERT INTO matriculas (aluno_id, turma_id, valor_mensalidade, desconto_aplicado)
       VALUES ($1,$2,$3,$4) RETURNING *`, [aluno.id, turma.id, valor, vDesc]);
    const matricula = mIns.rows[0];

    // Mensalidades do semestre escolhido (5 parcelas; bolsista usa "sem financeiro")
    for (const mes of mesesSem) {
      const venc = new Date(anoBase, mes, diaVenc);
      const comp = `${anoBase}-${String(mes + 1).padStart(2, '0')}`;
      await client.query(
        `INSERT INTO contas_receber
           (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final,
            vencimento, status, data_pagamento, forma_pagamento, recebido_por)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [aluno.id, matricula.id,
         `Mensalidade ${String(mes + 1).padStart(2, '0')}/${anoBase} — ${turma.curso_nome} ${turma.nivel_nome}`,
         comp, valor, vDesc, vFinal, venc,
         bolsista ? 'paga' : 'pendente',
         bolsista ? hoje : null,
         bolsista ? 'Bolsa integral' : null,
         bolsista ? req.usuario.id : null]);
    }
    const parcelas = mesesSem.length;

    // Taxa da Plataforma Acadêmica (campo separado): 01/02, 01/08 ou bolsista (não lançar)
    let plataformaLancada = false;
    let platMes = String(req.body.plataforma_mes || '').trim(); // '2' | '8' | 'sem'
    if (!['2', '8', 'sem'].includes(platMes)) {
      const querPlat = req.body.plataforma === true || req.body.plataforma === 'true';
      const platSemestre = String(turma.semestre || '').endsWith('.1') ? '2' : '8';
      if (isentoMensTaxa) { platMes = platSemestre; }        // IEMA/Especial pagam a Plataforma
      else { platMes = querPlat && semLanc !== 'sem' ? platSemestre : 'sem'; }
    }
    if (platMes === '2' || platMes === '8') {
      const valorPlat = Number(req.body.valor_plataforma) || Number(await getConfig('valor_plataforma', 35)) || 35;
      const mesPlat = platMes === '2' ? 1 : 7;
      const vencPlat = new Date(anoBase, mesPlat, 5); // 05/02 ou 05/08 — mesma data impressa no termo
      const compPlat = `${anoBase}-${String(mesPlat + 1).padStart(2, '0')}`;
      await client.query(
        `INSERT INTO contas_receber
           (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final,
            vencimento, status, data_pagamento, forma_pagamento, recebido_por)
         VALUES ($1,$2,$3,$4,$5,0,$5,$6,'pendente',NULL,NULL,NULL)`,
        [aluno.id, matricula.id,
         `Taxa da Plataforma Acadêmica — ${turma.curso_nome} ${turma.nivel_nome}`,
         compPlat, valorPlat, vencPlat]);
      plataformaLancada = true;
    }

    // Lançamento da taxa (já quitada) + dados do recibo automático
    let recibo = null;
    if (taxa > 0) {
      const comp0 = `${hoje.getFullYear()}-${String(hoje.getMonth() + 1).padStart(2, '0')}`;
      const tIns = await client.query(
        `INSERT INTO contas_receber
           (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final,
            vencimento, status, data_pagamento, forma_pagamento, recebido_por)
         VALUES ($1,$2,$3,$4,$5,0,$5,$6,'paga',$6,$7,$8) RETURNING id`,
        [aluno.id, matricula.id,
         `Taxa de Matrícula — ${turma.curso_nome} ${turma.nivel_nome} (${turma.nome})`,
         comp0, taxa, hoje, formaTaxa, req.usuario.id]);
      recibo = {
        numero: tIns.rows[0].id, aluno_nome: aluno.nome,
        curso: turma.curso_nome, nivel: turma.nivel_nome, turma: turma.nome,
        turno: turma.turno, horario: turma.horario, semestre: turma.semestre,
        valor: taxa, forma: formaTaxa, data: hoje
      };
    }
    let preMatriculaEfetivada = false;
    if (req.body.pre_matricula_id) {
      const upm = await client.query(
        `UPDATE pre_matriculas SET status='efetivada', aluno_id=$2, matricula_id=$3, efetivada_em=NOW(), efetivada_por=$4
           WHERE id=$1 AND status='pendente' RETURNING id`,
        [Number(req.body.pre_matricula_id), aluno.id, matricula.id, req.usuario.id]);
      preMatriculaEfetivada = upm.rows.length > 0;
    }
    await client.query('COMMIT'); client.release();
    res.status(201).json({ matricula, mensalidades_geradas: parcelas, plataforma_lancada: plataformaLancada, bolsista, recibo, pre_matricula_efetivada: preMatriculaEfetivada });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch {}
    client.release();
    if (e.code === '23505') return res.status(409).json({ erro: 'Este aluno já está matriculado nesta turma.' });
    console.error('Erro POST matricula:', e);
    res.status(500).json({ erro: 'Erro ao efetivar matrícula.' });
  }
});

app.put('/admin/matriculas/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const novo = req.body.status;
    if (!['ativa', 'trancada', 'cancelada'].includes(novo)) return res.status(400).json({ erro: 'Status inválido.' });
    const r = await pool.query(
      `UPDATE matriculas SET status = $1 WHERE id = $2 AND status <> 'concluida' RETURNING *`,
      [novo, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Matrícula não encontrada (ou já concluída).' });
    if (novo === 'cancelada' || novo === 'trancada') {
      await pool.query(`UPDATE contas_receber SET status = 'cancelada' WHERE matricula_id = $1 AND status IN ('pendente','atrasada')`, [req.params.id]);
    }
    res.json({ mensagem: 'Matrícula atualizada.', matricula: r.rows[0] });
  } catch (e) { console.error('Erro PUT matricula:', e); res.status(500).json({ erro: 'Erro ao atualizar matrícula.' }); }
});

// ============================================================
// 8C. CONTAS A RECEBER — extrato e baixa com pontualidade (Fase 3)
// ============================================================
app.get('/admin/contas-receber', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = []; const params = [];
    if (req.query.aluno_id) { params.push(req.query.aluno_id); cond.push(`cr.aluno_id = $${params.length}`); }
    if (req.query.status) { params.push(req.query.status); cond.push(`cr.status = $${params.length}`); }
    if (req.query.competencia) { params.push(req.query.competencia); cond.push(`cr.competencia = $${params.length}`); }
    if (req.query.tipo) {
      const t = req.query.tipo;
      if (t === 'mensalidade') cond.push(`cr.descricao ILIKE 'Mensalidade%'`);
      else if (t === 'plataforma') cond.push(`cr.descricao ILIKE 'Taxa da Plataforma%'`);
      else if (t === 'matricula') cond.push(`cr.descricao ILIKE 'Taxa de Matrícula%'`);
    }
    if (req.query.busca) {
      params.push(`%${req.query.busca}%`);
      cond.push(`(a.nome ILIKE $${params.length} OR cr.cliente_nome ILIKE $${params.length} OR cr.numero_documento ILIKE $${params.length} OR EXISTS (
        SELECT 1 FROM aluno_responsavel arb JOIN responsaveis rb ON rb.id = arb.responsavel_id
        WHERE arb.aluno_id = cr.aluno_id AND rb.nome ILIKE $${params.length}))`);
    }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT cr.*, COALESCE(a.nome, cr.cliente_nome) AS aluno_nome, t.nome AS turma_nome, t.turno, t.horario, t.semestre,
              n.nome AS nivel_nome, c.nome AS curso_nome, pgt.nome AS pagante_nome
       FROM contas_receber cr
       LEFT JOIN alunos a ON a.id = cr.aluno_id
       LEFT JOIN matriculas m ON m.id = cr.matricula_id
       LEFT JOIN turmas t ON t.id = m.turma_id
       LEFT JOIN niveis n ON n.id = t.nivel_id
       LEFT JOIN cursos c ON c.id = n.curso_id
       LEFT JOIN LATERAL (
         SELECT r2.nome FROM aluno_responsavel ar2
         JOIN responsaveis r2 ON r2.id = ar2.responsavel_id
         WHERE ar2.aluno_id = cr.aluno_id AND ar2.responsavel_financeiro = TRUE
         ORDER BY ar2.id LIMIT 1
       ) pgt ON TRUE
       ${where} ORDER BY cr.vencimento, cr.id`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET contas-receber:', e); res.status(500).json({ erro: 'Erro ao listar cobranças.' }); }
});

app.put('/admin/contas-receber/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const c = await pool.query(`SELECT status FROM contas_receber WHERE id = $1`, [req.params.id]);
    if (!c.rows.length) return res.status(404).json({ erro: 'Cobrança não encontrada.' });
    const sets = []; const params = [];
    if (req.body.vencimento) { params.push(req.body.vencimento); sets.push(`vencimento = $${params.length}`); }
    if (req.body.valor_final !== undefined && req.body.valor_final !== null && req.body.valor_final !== '') {
      params.push(Number(req.body.valor_final)); sets.push(`valor_final = $${params.length}`);
    }
    if (typeof req.body.descricao === 'string' && req.body.descricao.trim()) {
      params.push(req.body.descricao.trim()); sets.push(`descricao = $${params.length}`);
    }
    if (!sets.length) return res.status(400).json({ erro: 'Nada para atualizar.' });
    params.push(req.params.id);
    await pool.query(`UPDATE contas_receber SET ${sets.join(', ')} WHERE id = $${params.length}`, params);
    // reavalia atrasada/pendente pelo novo vencimento (não mexe em paga/cancelada)
    await pool.query(
      `UPDATE contas_receber SET status = CASE WHEN vencimento < CURRENT_DATE THEN 'atrasada' ELSE 'pendente' END
         WHERE id = $1 AND status IN ('pendente','atrasada')`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro editar conta:', e); res.status(500).json({ erro: 'Erro ao salvar a cobrança.' }); }
});

app.post('/admin/contas-receber', autenticar, somenteGestao, async (req, res) => {
  try {
    const descricao = String(req.body.descricao || '').trim();
    const valor = Number(req.body.valor || 0);
    const vencimento = String(req.body.vencimento || '').trim();
    if (!descricao) return res.status(400).json({ erro: 'Informe a descrição da cobrança.' });
    if (!(valor > 0)) return res.status(400).json({ erro: 'Informe um valor maior que zero.' });
    if (!vencimento) return res.status(400).json({ erro: 'Informe o vencimento.' });
    const alunoId = req.body.aluno_id ? Number(req.body.aluno_id) : null;
    const clienteNome = String(req.body.cliente_nome || '').trim() || null;
    if (!alunoId && !clienteNome) return res.status(400).json({ erro: 'Informe um aluno ou o nome do cliente.' });
    const competencia = String(req.body.competencia || '').trim() || vencimento.slice(0, 7);
    const r = await pool.query(
      `INSERT INTO contas_receber
         (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final, vencimento, status, cliente_nome)
       VALUES ($1, NULL, $2, $3, $4, 0, $4, $5, 'pendente', $6) RETURNING *`,
      [alunoId, descricao, competencia, valor, vencimento, clienteNome]);
    res.status(201).json(r.rows[0]);
  } catch (e) { console.error('Erro POST conta avulsa:', e); res.status(500).json({ erro: 'Erro ao lançar a conta a receber.' }); }
});

app.post('/admin/contas-receber/:id/baixa', autenticar, somenteGestao, async (req, res) => {
  try {
    const forma = String(req.body.forma_pagamento || '').trim();
    if (!forma) return res.status(400).json({ erro: 'Informe a forma de pagamento.' });

    const cq = await pool.query(
      `SELECT cr.*, COALESCE(a.nome, cr.cliente_nome) AS aluno_nome, t.nome AS turma_nome, t.turno, t.horario, t.semestre,
              n.nome AS nivel_nome, c.nome AS curso_nome
       FROM contas_receber cr
       LEFT JOIN alunos a ON a.id = cr.aluno_id
       LEFT JOIN matriculas m ON m.id = cr.matricula_id
       LEFT JOIN turmas t ON t.id = m.turma_id
       LEFT JOIN niveis n ON n.id = t.nivel_id
       LEFT JOIN cursos c ON c.id = n.curso_id
       WHERE cr.id = $1`, [req.params.id]);
    if (!cq.rows.length) return res.status(404).json({ erro: 'Cobrança não encontrada.' });
    const conta = cq.rows[0];
    if (!['pendente', 'atrasada'].includes(conta.status)) {
      return res.status(409).json({ erro: `Esta cobrança já está ${conta.status}.` });
    }

    const dataPg = req.body.data_pagamento
      ? new Date(req.body.data_pagamento + 'T12:00:00') : new Date();
    const valorFinal = Number(conta.valor_final);

    // Desconto: usa o informado na baixa; se ausente, sugere a pontualidade (mensalidade paga até o vencimento)
    const ehMensalidade = String(conta.descricao || '').startsWith('Mensalidade');
    const pontual = dataPg.toISOString().slice(0, 10) <= new Date(conta.vencimento).toISOString().slice(0, 10);
    const descCfg = Number(await getConfig('desconto_pontualidade', 0)) || 0;
    const sugestao = (ehMensalidade && pontual) ? Math.min(descCfg, valorFinal) : 0;
    let desconto = req.body.desconto !== undefined ? Number(req.body.desconto) || 0 : sugestao;
    if (ehMensalidade && pontual) desconto = Math.max(desconto, sugestao); // garante o desconto automático de pontualidade
    desconto = +Math.max(0, Math.min(desconto, valorFinal)).toFixed(2);
    const juros = +Math.max(0, Number(req.body.juros || 0)).toFixed(2);
    let valorRecebido = req.body.valor_recebido !== undefined
      ? Number(req.body.valor_recebido) || 0
      : +(valorFinal - desconto + juros).toFixed(2);
    valorRecebido = +Math.max(0, valorRecebido).toFixed(2);

    await pool.query(
      `UPDATE contas_receber SET status='paga', data_pagamento=$1, forma_pagamento=$2,
              desconto_pontualidade=$3, juros=$4, valor_recebido=$5, recebido_por=$6 WHERE id=$7`,
      [dataPg, forma, desconto, juros, valorRecebido, req.usuario.id, req.params.id]);

    res.json({
      mensagem: 'Pagamento registrado.',
      recibo: {
        numero: conta.numero_documento, aluno_nome: conta.aluno_nome,
        referente: conta.descricao + (conta.semestre ? ` · Semestre ${conta.semestre}` : ''),
        turma: conta.turma_nome, turno: conta.turno, horario: conta.horario,
        valor_base: valorFinal, desconto, juros, desconto_pontualidade: desconto,
        valor: valorRecebido, forma, data: dataPg
      }
    });
  } catch (e) { console.error('Erro baixa contas-receber:', e); res.status(500).json({ erro: 'Erro ao registrar o pagamento.' }); }
});

app.post('/admin/contas-receber/:id/estorno', autenticar, somenteGestao, async (req, res) => {
  try {
    const cq = await pool.query(`SELECT id, status, vencimento FROM contas_receber WHERE id = $1`, [req.params.id]);
    if (!cq.rows.length) return res.status(404).json({ erro: 'Cobrança não encontrada.' });
    const conta = cq.rows[0];
    if (conta.status !== 'paga') return res.status(409).json({ erro: 'Só é possível estornar um título já pago.' });
    const novoStatus = new Date(conta.vencimento) < new Date(new Date().toDateString()) ? 'atrasada' : 'pendente';
    await pool.query(
      `UPDATE contas_receber SET status=$1, data_pagamento=NULL, forma_pagamento=NULL,
         desconto_pontualidade=0, juros=0, valor_recebido=NULL, recebido_por=NULL WHERE id=$2`,
      [novoStatus, req.params.id]);
    res.json({ mensagem: 'Pagamento estornado. O título voltou para ' + novoStatus + '.', status: novoStatus });
  } catch (e) { console.error('Erro estorno contas-receber:', e); res.status(500).json({ erro: 'Erro ao estornar o pagamento.' }); }
});

// ============================================================
// 9. CRUD — FORNECEDORES
// ============================================================
app.get('/admin/fornecedores', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT * FROM fornecedores ORDER BY nome`);
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET fornecedores:', e);
    res.status(500).json({ erro: 'Erro ao listar fornecedores.' });
  }
});

app.post('/admin/fornecedores', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome']);
    if (erro) return res.status(400).json({ erro });
    const r = await pool.query(
      `INSERT INTO fornecedores (nome, cpf_cnpj, email, whatsapp, categoria, observacoes)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [req.body.nome, req.body.cpf_cnpj || null, req.body.email || null,
       req.body.whatsapp || null, req.body.categoria || null, req.body.observacoes || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    console.error('Erro POST fornecedor:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar fornecedor.' });
  }
});

app.put('/admin/fornecedores/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM fornecedores WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Fornecedor não encontrado.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE fornecedores SET nome=$1, cpf_cnpj=$2, email=$3, whatsapp=$4, categoria=$5, observacoes=$6, status=$7
       WHERE id=$8 RETURNING *`,
      [
        req.body.nome ?? x.nome, req.body.cpf_cnpj ?? x.cpf_cnpj, req.body.email ?? x.email,
        req.body.whatsapp ?? x.whatsapp, req.body.categoria ?? x.categoria,
        req.body.observacoes ?? x.observacoes, req.body.status ?? x.status, req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    console.error('Erro PUT fornecedor:', e);
    res.status(500).json({ erro: 'Erro ao atualizar fornecedor.' });
  }
});

app.delete('/admin/fornecedores/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const c = await pool.query(`SELECT COUNT(*)::int AS n FROM contas_pagar WHERE fornecedor_id = $1`, [req.params.id]);
    if (c.rows[0].n > 0) return res.status(409).json({ erro: 'Fornecedor possui contas registradas. Altere o status para "inativo" em vez de excluir.' });
    const r = await pool.query(`DELETE FROM fornecedores WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Fornecedor não encontrado.' });
    res.json({ mensagem: 'Fornecedor excluído.' });
  } catch (e) {
    console.error('Erro DELETE fornecedor:', e);
    res.status(500).json({ erro: 'Erro ao excluir fornecedor.' });
  }
});

// ============================================================
// 9B. CONTAS A PAGAR (Fase 3) + marcação automática de atrasados
// ============================================================
app.get('/admin/contas-pagar', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = []; const params = [];
    if (req.query.status) { params.push(req.query.status); cond.push(`cp.status = $${params.length}`); }
    if (req.query.categoria) { params.push(req.query.categoria); cond.push(`cp.categoria = $${params.length}`); }
    if (req.query.busca) { params.push(`%${req.query.busca}%`); cond.push(`(cp.descricao ILIKE $${params.length} OR f.nome ILIKE $${params.length})`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT cp.*, f.nome AS fornecedor_nome
       FROM contas_pagar cp LEFT JOIN fornecedores f ON f.id = cp.fornecedor_id
       ${where} ORDER BY cp.vencimento, cp.id`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET contas-pagar:', e); res.status(500).json({ erro: 'Erro ao listar contas a pagar.' }); }
});

app.post('/admin/contas-pagar', autenticar, somenteGestao, async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['descricao', 'valor', 'vencimento']);
    if (erro) return res.status(400).json({ erro });
    const r = await pool.query(
      `INSERT INTO contas_pagar (fornecedor_id, descricao, categoria, valor, vencimento, criado_por)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [req.body.fornecedor_id || null, req.body.descricao, req.body.categoria || null,
       Number(req.body.valor), req.body.vencimento, req.usuario.id]);
    res.status(201).json(r.rows[0]);
  } catch (e) { console.error('Erro POST contas-pagar:', e); res.status(500).json({ erro: 'Erro ao cadastrar conta a pagar.' }); }
});

app.put('/admin/contas-pagar/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM contas_pagar WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Conta não encontrada.' });
    const x = atual.rows[0];
    const r = await pool.query(
      `UPDATE contas_pagar SET fornecedor_id=$1, descricao=$2, categoria=$3, valor=$4, vencimento=$5 WHERE id=$6 RETURNING *`,
      [req.body.fornecedor_id !== undefined ? req.body.fornecedor_id : x.fornecedor_id,
       req.body.descricao ?? x.descricao, req.body.categoria ?? x.categoria,
       req.body.valor !== undefined ? Number(req.body.valor) : x.valor,
       req.body.vencimento ?? x.vencimento, req.params.id]);
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro PUT contas-pagar:', e); res.status(500).json({ erro: 'Erro ao atualizar conta a pagar.' }); }
});

app.post('/admin/contas-pagar/:id/baixa', autenticar, somenteGestao, async (req, res) => {
  try {
    const forma = String(req.body.forma_pagamento || '').trim();
    if (!forma) return res.status(400).json({ erro: 'Informe a forma de pagamento.' });
    const dataPg = req.body.data_pagamento ? new Date(req.body.data_pagamento + 'T12:00:00') : new Date();
    const r = await pool.query(
      `UPDATE contas_pagar SET status='paga', data_pagamento=$1, forma_pagamento=$2 WHERE id=$3 AND status <> 'cancelada' RETURNING *`,
      [dataPg, forma, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Conta não encontrada (ou cancelada).' });
    res.json({ mensagem: 'Conta paga.', conta: r.rows[0] });
  } catch (e) { console.error('Erro baixa contas-pagar:', e); res.status(500).json({ erro: 'Erro ao pagar a conta.' }); }
});

app.delete('/admin/contas-pagar/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM contas_pagar WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Conta não encontrada.' });
    res.json({ mensagem: 'Conta a pagar excluída.' });
  } catch (e) { console.error('Erro DELETE contas-pagar:', e); res.status(500).json({ erro: 'Erro ao excluir conta a pagar.' }); }
});

// ============================================================
// 9C. RELATÓRIOS (Fase 5 — núcleo financeiro e de turmas)
// ============================================================
app.get('/admin/relatorios/financeiro', autenticar, somenteGestao, async (req, res) => {
  try {
    const hoje = new Date();
    const ini = req.query.inicio || `${hoje.getFullYear()}-${String(hoje.getMonth() + 1).padStart(2, '0')}-01`;
    const fim = req.query.fim || hoje.toISOString().slice(0, 10);

    const recebido = await pool.query(
      `SELECT COALESCE(SUM(COALESCE(valor_recebido, valor_final - desconto_pontualidade)),0)::numeric AS total, COUNT(*)::int AS qtd
       FROM contas_receber WHERE status='paga' AND data_pagamento::date BETWEEN $1 AND $2`, [ini, fim]);
    const porForma = await pool.query(
      `SELECT forma_pagamento, COALESCE(SUM(COALESCE(valor_recebido, valor_final - desconto_pontualidade)),0)::numeric AS total, COUNT(*)::int AS qtd
       FROM contas_receber WHERE status='paga' AND data_pagamento::date BETWEEN $1 AND $2
       GROUP BY forma_pagamento ORDER BY total DESC`, [ini, fim]);
    const aberto = await pool.query(
      `SELECT COALESCE(SUM(valor_final),0)::numeric AS total, COUNT(*)::int AS qtd,
              COALESCE(SUM(valor_final) FILTER (WHERE status='atrasada'),0)::numeric AS total_atrasado,
              COUNT(*) FILTER (WHERE status='atrasada')::int AS qtd_atrasado
       FROM contas_receber WHERE status IN ('pendente','atrasada')`);
    const pontualidade = await pool.query(
      `SELECT COALESCE(SUM(desconto_pontualidade),0)::numeric AS total
       FROM contas_receber WHERE status='paga' AND data_pagamento::date BETWEEN $1 AND $2`, [ini, fim]);
    const bolsas = await pool.query(
      `SELECT COALESCE(SUM(valor_original),0)::numeric AS total, COUNT(*)::int AS qtd
       FROM contas_receber WHERE forma_pagamento='Bolsa integral' AND data_pagamento::date BETWEEN $1 AND $2`, [ini, fim]);
    const pago = await pool.query(
      `SELECT COALESCE(SUM(valor),0)::numeric AS total, COUNT(*)::int AS qtd
       FROM contas_pagar WHERE status='paga' AND data_pagamento::date BETWEEN $1 AND $2`, [ini, fim]);
    const aPagar = await pool.query(
      `SELECT COALESCE(SUM(valor),0)::numeric AS total, COUNT(*)::int AS qtd,
              COALESCE(SUM(valor) FILTER (WHERE status='atrasada'),0)::numeric AS total_atrasado
       FROM contas_pagar WHERE status IN ('pendente','atrasada')`);

    res.json({
      periodo: { inicio: ini, fim },
      recebido: recebido.rows[0], por_forma: porForma.rows, a_receber: aberto.rows[0],
      pontualidade_concedida: pontualidade.rows[0].total, bolsas: bolsas.rows[0],
      pago: pago.rows[0], a_pagar: aPagar.rows[0]
    });
  } catch (e) { console.error('Erro relatório financeiro:', e); res.status(500).json({ erro: 'Erro ao gerar relatório financeiro.' }); }
});

app.get('/admin/relatorios/turmas', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = []; const params = [];
    if (req.query.semestre) { params.push(req.query.semestre); cond.push(`t.semestre = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT t.id, t.nome, t.semestre, t.turno, t.horario, t.capacidade, t.status,
              c.nome AS curso_nome, n.nome AS nivel_nome, p.nome AS professor_nome,
              (SELECT COUNT(*)::int FROM matriculas m WHERE m.turma_id=t.id AND m.status='ativa') AS matriculados,
              (SELECT COUNT(*)::int FROM matriculas m JOIN alunos a ON a.id=m.aluno_id WHERE m.turma_id=t.id AND m.status='ativa' AND a.modalidade='bolsista') AS bolsistas
       FROM turmas t JOIN niveis n ON n.id=t.nivel_id JOIN cursos c ON c.id=n.curso_id
       LEFT JOIN professores p ON p.id=t.professor_id
       ${where} ORDER BY t.semestre DESC, c.nome, n.ordem, t.nome`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro relatório turmas:', e); res.status(500).json({ erro: 'Erro ao gerar relatório de turmas.' }); }
});

app.get('/admin/relatorios/financeiro-detalhado', autenticar, somenteGestao, async (req, res) => {
  try {
    const hoje = new Date();
    const ini = req.query.inicio || `${hoje.getFullYear()}-${String(hoje.getMonth() + 1).padStart(2, '0')}-01`;
    const fim = req.query.fim || hoje.toISOString().slice(0, 10);

    const SELECT = `
      SELECT cr.id, cr.descricao, cr.competencia, cr.vencimento, cr.valor_final, cr.desconto_pontualidade,
             cr.data_pagamento, cr.forma_pagamento, cr.status,
             CASE WHEN cr.descricao ILIKE 'Taxa da Plataforma%' THEN 'Taxa de Plataforma' WHEN cr.descricao ILIKE 'Mensalidade%' THEN 'Mensalidade' WHEN cr.descricao ILIKE 'Taxa de Matrícula%' THEN 'Matrícula' ELSE 'Outros' END AS modalidade,
             COALESCE(a.nome, cr.cliente_nome) AS aluno_nome, pgt.nome AS pagante_nome,
             CASE WHEN cr.descricao LIKE 'Mensalidade%' THEN
               (SELECT COUNT(*) FROM contas_receber x WHERE x.matricula_id = cr.matricula_id
                 AND x.descricao LIKE 'Mensalidade%' AND x.vencimento <= cr.vencimento) END AS parcela_num,
             CASE WHEN cr.descricao LIKE 'Mensalidade%' THEN
               (SELECT COUNT(*) FROM contas_receber x WHERE x.matricula_id = cr.matricula_id
                 AND x.descricao LIKE 'Mensalidade%') END AS parcela_total
      FROM contas_receber cr
      LEFT JOIN alunos a ON a.id = cr.aluno_id
      LEFT JOIN LATERAL (
        SELECT r2.nome FROM aluno_responsavel ar2 JOIN responsaveis r2 ON r2.id = ar2.responsavel_id
        WHERE ar2.aluno_id = cr.aluno_id AND ar2.responsavel_financeiro = TRUE ORDER BY ar2.id LIMIT 1
      ) pgt ON TRUE `;

    const recebidas = await pool.query(
      `${SELECT} WHERE cr.status='paga' AND cr.data_pagamento::date BETWEEN $1 AND $2
       ORDER BY cr.data_pagamento, pgt.nome NULLS LAST, a.nome`, [ini, fim]);
    const aReceber = await pool.query(
      `${SELECT} WHERE cr.status='pendente' AND cr.vencimento BETWEEN $1 AND $2
       ORDER BY cr.vencimento, pgt.nome NULLS LAST, a.nome`, [ini, fim]);
    const vencidas = await pool.query(
      `${SELECT} WHERE cr.status='atrasada' AND cr.vencimento <= $1
       ORDER BY cr.vencimento, pgt.nome NULLS LAST, a.nome`, [fim]);

    const soma = (rows, campo) => rows.reduce((s, r) => s + Number(r[campo] || 0), 0);
    res.json({
      periodo: { inicio: ini, fim },
      recebidas: recebidas.rows, a_receber: aReceber.rows, vencidas: vencidas.rows,
      totais: {
        recebido: recebidas.rows.reduce((s, r) => s + (Number(r.valor_final) - Number(r.desconto_pontualidade || 0)), 0),
        a_receber: soma(aReceber.rows, 'valor_final'),
        vencido: soma(vencidas.rows, 'valor_final')
      }
    });
  } catch (e) { console.error('Erro relatório detalhado:', e); res.status(500).json({ erro: 'Erro ao gerar relatório detalhado.' }); }
});

// ============================================================
// 10. CRUD — USUÁRIOS (apenas master)
// ============================================================
app.get('/admin/usuarios', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, codigo, nome, cpf, email, whatsapp, data_nascimento, perfil, referencia_id, status, senha_provisoria, criado_em, ultimo_acesso
       FROM usuarios ORDER BY nome`
    );
    res.json(r.rows);
  } catch (e) {
    console.error('Erro GET usuarios:', e);
    res.status(500).json({ erro: 'Erro ao listar usuários.' });
  }
});

app.post('/admin/usuarios', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const erro = obrigatorios(req.body, ['nome', 'cpf', 'senha', 'perfil']);
    if (erro) return res.status(400).json({ erro });
    if (String(req.body.senha).length < 8) return res.status(400).json({ erro: 'A senha deve ter ao menos 8 caracteres.' });
    if (!cpfValido(soDigitos(req.body.cpf))) return res.status(400).json({ erro: 'CPF do usuário inválido — confira os dígitos.' });
    const hash = await bcrypt.hash(req.body.senha, 10);
    const r = await pool.query(
      `INSERT INTO usuarios (nome, cpf, email, whatsapp, senha_hash, data_nascimento, perfil, referencia_id, senha_provisoria)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,TRUE)
       RETURNING id, nome, cpf, perfil, referencia_id, status`,
      [req.body.nome, soDigitos(req.body.cpf), req.body.email || null, req.body.whatsapp || null,
       hash, req.body.data_nascimento || null, req.body.perfil, req.body.referencia_id || null]
    );
    res.status(201).json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe usuário com este CPF.' });
    console.error('Erro POST usuario:', e);
    res.status(500).json({ erro: 'Erro ao cadastrar usuário.' });
  }
});

app.put('/admin/usuarios/:id', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const atual = await pool.query(`SELECT * FROM usuarios WHERE id = $1`, [req.params.id]);
    if (!atual.rows.length) return res.status(404).json({ erro: 'Usuário não encontrado.' });
    const x = atual.rows[0];
    if (req.body.cpf !== undefined && !cpfValido(soDigitos(req.body.cpf))) {
      return res.status(400).json({ erro: 'CPF do usuário inválido — confira os dígitos.' });
    }

    // Proteção: não permitir inativar/rebaixar o último master ativo
    const novoPerfil = req.body.perfil ?? x.perfil;
    const novoStatus = req.body.status ?? x.status;
    if (x.perfil === 'master' && (novoPerfil !== 'master' || novoStatus !== 'ativo')) {
      const outros = await pool.query(`SELECT COUNT(*)::int AS n FROM usuarios WHERE perfil='master' AND status='ativo' AND id <> $1`, [x.id]);
      if (outros.rows[0].n === 0) return res.status(409).json({ erro: 'Não é possível inativar ou rebaixar o único usuário master ativo.' });
    }

    let senha_hash = x.senha_hash;
    let senha_provisoria = x.senha_provisoria;
    if (req.body.senha) {
      if (String(req.body.senha).length < 8) return res.status(400).json({ erro: 'A senha deve ter ao menos 8 caracteres.' });
      senha_hash = await bcrypt.hash(req.body.senha, 10);
      senha_provisoria = true;
    }
    const r = await pool.query(
      `UPDATE usuarios SET nome=$1, cpf=$2, email=$3, whatsapp=$4, data_nascimento=$5, perfil=$6, referencia_id=$7, status=$8, senha_hash=$9, senha_provisoria=$10
       WHERE id=$11 RETURNING id, nome, cpf, perfil, referencia_id, status`,
      [
        req.body.nome ?? x.nome,
        req.body.cpf !== undefined ? soDigitos(req.body.cpf) : x.cpf,
        req.body.email ?? x.email, req.body.whatsapp ?? x.whatsapp,
        req.body.data_nascimento ?? x.data_nascimento,
        novoPerfil, req.body.referencia_id ?? x.referencia_id, novoStatus,
        senha_hash, senha_provisoria, req.params.id
      ]
    );
    res.json(r.rows[0]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe usuário com este CPF.' });
    console.error('Erro PUT usuario:', e);
    res.status(500).json({ erro: 'Erro ao atualizar usuário.' });
  }
});

app.delete('/admin/usuarios/:id', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    if (Number(req.params.id) === req.usuario.id) {
      return res.status(409).json({ erro: 'Você não pode excluir o próprio usuário em uso.' });
    }
    const alvo = await pool.query(`SELECT perfil, status FROM usuarios WHERE id = $1`, [req.params.id]);
    if (!alvo.rows.length) return res.status(404).json({ erro: 'Usuário não encontrado.' });
    if (alvo.rows[0].perfil === 'master') {
      const outros = await pool.query(`SELECT COUNT(*)::int AS n FROM usuarios WHERE perfil='master' AND status='ativo' AND id <> $1`, [req.params.id]);
      if (outros.rows[0].n === 0) return res.status(409).json({ erro: 'Não é possível excluir o único usuário master ativo.' });
    }
    await pool.query(`DELETE FROM usuarios WHERE id = $1`, [req.params.id]);
    res.json({ mensagem: 'Usuário excluído.' });
  } catch (e) {
    console.error('Erro DELETE usuario:', e);
    res.status(500).json({ erro: 'Erro ao excluir usuário.' });
  }
});

// ============================================================
// 11. FRONTEND SERVIDO PELO BACKEND (pasta /public no repositório)
// ============================================================
const PASTA_PUBLIC = path.join(__dirname, 'public');
// ============================================================
// PORTAL DOS PAIS — PRÉ-INSCRIÇÃO ONLINE (públicas, sem autenticação)
// ============================================================
app.get('/publico/instituicao', limiterInstitucional, async (req, res) => {
  try {
    const inst = await getConfig('dados_instituicao', {}) || {};
    res.json({
      nome: inst.nome || 'Centro Maranhense de Idiomas e Culturas — CEMIC',
      cnpj: inst.cnpj || '',
      endereco: inst.endereco || '',
      telefone: inst.telefone || '',
      email: inst.email || ''
    });
  } catch (e) { console.error('Erro GET instituicao:', e); res.status(500).json({ erro: 'Erro ao carregar os dados institucionais.' }); }
});

app.get('/publico/opcoes', limiterPublico, async (req, res) => {
  try {
    const taxa = Number(await getConfig('taxa_matricula', 0)) || 0;
    const semestre = String(await getConfig('semestre_vigente', '') || '');
    const t = await pool.query(
      `SELECT DISTINCT turno FROM turmas WHERE status <> 'encerrada' AND turno IS NOT NULL AND turno <> '' ORDER BY turno`);
    let turnos = t.rows.map(r => r.turno);
    if (!turnos.length) turnos = ['Matutino', 'Vespertino'];
    res.json({ taxa_matricula: taxa, semestre, turnos });
  } catch (e) { console.error('Erro /publico/opcoes:', e); res.status(500).json({ erro: 'Erro ao carregar as opções de inscrição.' }); }
});

app.post('/publico/pre-inscricao', limiterPublico, async (req, res) => {
  try {
    const alunoNome = String(req.body.aluno_nome || '').trim();
    const nasc = String(req.body.aluno_data_nascimento || '').trim();
    const turno = String(req.body.turno || '').trim();
    const respNome = String(req.body.responsavel_nome || '').trim();
    const respZap = String(req.body.responsavel_whatsapp || '').trim();
    const respEmail = String(req.body.responsavel_email || '').trim();
    const respCpf = String(req.body.responsavel_cpf || '').trim();
    const alunoCpf = String(req.body.aluno_cpf || '').trim();
    const parentesco = String(req.body.parentesco || '').trim();
    const aceite = req.body.aceite_termos === true || req.body.aceite_termos === 'true';

    if (!alunoNome) return res.status(400).json({ erro: 'Informe o nome do aluno.' });
    if (!nasc) return res.status(400).json({ erro: 'Informe a data de nascimento do aluno.' });
    if (!turno) return res.status(400).json({ erro: 'Escolha o turno.' });
    if (!respNome) return res.status(400).json({ erro: 'Informe o nome do responsável.' });
    if (!respZap && !respEmail) return res.status(400).json({ erro: 'Informe ao menos um contato (WhatsApp ou e-mail).' });
    if (!aceite) return res.status(400).json({ erro: 'É necessário aceitar os Termos e a Política de Privacidade.' });

    const dn = new Date(nasc + 'T12:00:00');
    if (isNaN(dn.getTime())) return res.status(400).json({ erro: 'Data de nascimento inválida.' });
    const hoje = new Date();
    let idade = hoje.getFullYear() - dn.getFullYear();
    const dm = hoje.getMonth() - dn.getMonth();
    if (dm < 0 || (dm === 0 && hoje.getDate() < dn.getDate())) idade--;
    if (idade < 0 || idade > 120) return res.status(400).json({ erro: 'Data de nascimento inválida.' });
    const programa = idade < 10 ? 'kids' : 'basico';

    const taxa = Number(await getConfig('taxa_matricula', 0)) || 0;

    const r = await pool.query(
      `INSERT INTO pre_inscricoes
         (aluno_nome, aluno_data_nascimento, aluno_cpf, programa, turno,
          responsavel_nome, responsavel_cpf, responsavel_whatsapp, responsavel_email, parentesco, valor_taxa)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
      [alunoNome.toUpperCase(), nasc, alunoCpf || null, programa, turno,
       respNome.toUpperCase(), respCpf || null, respZap || null, respEmail || null, parentesco || null, taxa]);
    const id = r.rows[0].id;
    const protocolo = `PRE-${hoje.getFullYear()}-${String(id).padStart(6, '0')}`;
    await pool.query(`UPDATE pre_inscricoes SET protocolo = $1 WHERE id = $2`, [protocolo, id]);

    res.status(201).json({
      id, protocolo, programa, programa_label: programa === 'kids' ? 'KIDS' : 'Básico',
      turno, idade, valor_taxa: taxa,
      mensagem: 'Pré-inscrição registrada. O pagamento da taxa via PIX será habilitado na próxima etapa.'
    });
  } catch (e) { console.error('Erro /publico/pre-inscricao:', e); res.status(500).json({ erro: 'Erro ao registrar a pré-inscrição.' }); }
});

app.post('/publico/rematricula', limiterPublico, async (req, res) => {
  try {
    const alunoNome = String(req.body.aluno_nome || '').trim();
    const alunoCpf = String(req.body.aluno_cpf || '').trim();
    const nasc = String(req.body.aluno_data_nascimento || '').trim();
    const turno = String(req.body.turno || '').trim();
    const semestre = String(req.body.semestre || '').trim();
    const respNome = String(req.body.responsavel_nome || '').trim();
    const respCpf = String(req.body.responsavel_cpf || '').trim();
    const respZap = String(req.body.responsavel_whatsapp || '').trim();
    const respEmail = String(req.body.responsavel_email || '').trim();
    const parentesco = String(req.body.parentesco || '').trim();
    const aceite = req.body.aceite_termos === true || req.body.aceite_termos === 'true';

    if (!alunoNome) return res.status(400).json({ erro: 'Informe o nome do aluno.' });
    if (!alunoCpf) return res.status(400).json({ erro: 'Informe o CPF do aluno.' });
    if (!semestre) return res.status(400).json({ erro: 'Selecione o semestre.' });
    if (turno !== 'Matutino' && turno !== 'Vespertino') return res.status(400).json({ erro: 'Selecione o turno (Matutino ou Vespertino).' });
    if (!respNome) return res.status(400).json({ erro: 'Informe o nome do responsável.' });
    if (!respZap && !respEmail) return res.status(400).json({ erro: 'Informe ao menos um contato do responsável (WhatsApp ou e-mail).' });
    if (!aceite) return res.status(400).json({ erro: 'É necessário estar ciente do Termo do semestre.' });

    let nascVal = null;
    if (nasc) { const dn = new Date(nasc + 'T12:00:00'); if (!isNaN(dn.getTime())) nascVal = nasc; }
    const taxa = Number(await getConfig('taxa_matricula', 0)) || 0;

    const r = await pool.query(
      `INSERT INTO pre_inscricoes
         (tipo, semestre, aluno_nome, aluno_data_nascimento, aluno_cpf, turno,
          responsavel_nome, responsavel_cpf, responsavel_whatsapp, responsavel_email, parentesco, valor_taxa)
       VALUES ('rematriculaonline',$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
      [semestre, alunoNome.toUpperCase(), nascVal, alunoCpf, turno,
       respNome.toUpperCase(), respCpf || null, respZap || null, respEmail || null, parentesco || null, taxa]);
    const id = r.rows[0].id;
    const protocolo = `REM-${new Date().getFullYear()}-${String(id).padStart(6, '0')}`;
    await pool.query(`UPDATE pre_inscricoes SET protocolo = $1 WHERE id = $2`, [protocolo, id]);

    res.status(201).json({
      id, protocolo, semestre, turno, valor_taxa: taxa,
      mensagem: 'Rematrícula registrada. Prossiga para o pagamento da taxa via PIX.'
    });
  } catch (e) { console.error('Erro /publico/rematricula:', e); res.status(500).json({ erro: 'Erro ao registrar a rematrícula.' }); }
});

app.post('/publico/portal/primeiro-acesso', limiterPrimeiroAcesso, async (req, res) => {
  try {
    const cpf = soDigitos(req.body.cpf);
    const senha = String(req.body.senha || '');
    if (!cpf) return res.status(400).json({ erro: 'Informe o CPF.' });
    if (senha.length < 6) return res.status(400).json({ erro: 'A senha deve ter ao menos 6 caracteres.' });
    const r = await pool.query(`SELECT id, senha_hash FROM responsaveis WHERE cpf = $1`, [cpf]);
    const resp = r.rows[0];
    if (!resp) return res.status(404).json({ erro: 'CPF não encontrado. Confirme com a secretaria se você está cadastrado como responsável do aluno.' });
    if (resp.senha_hash) return res.status(409).json({ erro: 'Você já possui senha cadastrada. Faça login.' });
    const hash = await bcrypt.hash(senha, 10);
    await pool.query(`UPDATE responsaveis SET senha_hash = $1 WHERE id = $2`, [hash, resp.id]);
    res.status(201).json({ mensagem: 'Senha cadastrada com sucesso. Agora é só fazer login.' });
  } catch (e) { console.error('Erro portal primeiro-acesso:', e); res.status(500).json({ erro: 'Erro ao cadastrar a senha.' }); }
});

app.post('/publico/portal/login', limiterLogin, async (req, res) => {
  try {
    const cpf = soDigitos(req.body.cpf);
    const senha = String(req.body.senha || '');
    if (!cpf || !senha) return res.status(400).json({ erro: 'Informe CPF e senha.' });
    const r = await pool.query(`SELECT id, nome, senha_hash FROM responsaveis WHERE cpf = $1`, [cpf]);
    const resp = r.rows[0];
    if (!resp) return res.status(401).json({ erro: 'CPF ou senha inválidos.' });
    if (!resp.senha_hash) return res.status(409).json({ erro: 'Primeiro acesso necessário. Toque em "Primeiro acesso" para cadastrar sua senha.' });
    const ok = await bcrypt.compare(senha, resp.senha_hash);
    if (!ok) return res.status(401).json({ erro: 'CPF ou senha inválidos.' });
    const token = jwt.sign({ responsavel_id: resp.id, nome: resp.nome, perfil: 'responsavel' }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ token, responsavel: { nome: resp.nome }, alunos: await alunosDoResponsavel(resp.id) });
  } catch (e) { console.error('Erro portal login:', e); res.status(500).json({ erro: 'Erro ao entrar.' }); }
});

app.get('/publico/portal/alunos', autenticarResponsavel, async (req, res) => {
  try { res.json(await alunosDoResponsavel(req.responsavelId)); }
  catch (e) { console.error('Erro portal alunos:', e); res.status(500).json({ erro: 'Erro ao carregar os alunos.' }); }
});

// ================= English Platform — liberação de acesso =================
// Fluxo: PIX pago na plataforma -> este endpoint registra a solicitação (status 'pendente')
// -> o master vê na tela "English Platform" do Gestão e autoriza -> acesso liberado.
// Em produção, quem confirma o pagamento é o webhook do Mercado Pago (fonte da verdade);
// aqui o responsável autenticado registra o pedido após o PIX, restrito aos seus próprios filhos.
async function statusEnglishPlatform(respId) {
  const r = await pool.query(
    `SELECT a.id AS aluno_id, a.nome, COALESCE(ep.status,'nenhum') AS status,
            ep.pago_em, ep.autorizado_em
       FROM aluno_responsavel ar
       JOIN alunos a ON a.id = ar.aluno_id
       LEFT JOIN english_platform_acesso ep ON ep.aluno_id = a.id
      WHERE ar.responsavel_id = $1
      ORDER BY a.nome`, [respId]);
  return r.rows;
}
app.get('/publico/portal/english-platform/status', autenticarResponsavel, async (req, res) => {
  try { res.json(await statusEnglishPlatform(req.responsavelId)); }
  catch (e) { console.error('Erro EP status:', e); res.status(500).json({ erro: 'Erro ao consultar o acesso.' }); }
});
// ===== Desempenho na Plataforma: nota automática (0-100% -> 0-10) =====
async function computeDesempenhoPct(alunoId) {
  const q = await pool.query(
    `SELECT COALESCE(SUM((respostas->>'acertos')::int),0) AS acertos,
            COALESCE(SUM((respostas->>'total')::int),0)  AS total
       FROM english_platform_progresso
      WHERE aluno_id = $1 AND estacao IN ('listening','vocab','check')
        AND respostas ? 'total' AND (respostas->>'total') ~ '^[0-9]+$'`, [alunoId]);
  const row = q.rows[0];
  const total = Number(row && row.total) || 0;
  if (total <= 0) return null;            // sem correcao registrada ainda (atividade antiga)
  const acertos = Number(row.acertos) || 0;
  return Math.min(100, Math.round(acertos / total * 100));
}
async function atualizarNotaDesempenho(alunoId) {
  try {
    const pct = await computeDesempenhoPct(alunoId);
    if (pct == null) return;
    const nota = Math.min(10, Math.round(pct) / 10); // 78% -> 7.8
    const mat = await pool.query(
      `SELECT id AS matricula_id, turma_id FROM matriculas WHERE aluno_id = $1 AND status = 'ativa' ORDER BY id DESC LIMIT 1`, [alunoId]);
    if (!mat.rows.length) return;
    const { matricula_id, turma_id } = mat.rows[0];
    const av = await pool.query(
      `SELECT id FROM avaliacoes WHERE turma_id = $1 AND bimestre = 1 AND nome ILIKE '%desempenho%plataforma%' ORDER BY id LIMIT 1`, [turma_id]);
    if (!av.rows.length) return; // avaliação do modelo ainda não criada nesta turma
    await pool.query(
      `INSERT INTO notas (avaliacao_id, matricula_id, nota, lancada_em) VALUES ($1,$2,$3,NOW())
       ON CONFLICT (avaliacao_id, matricula_id) DO UPDATE SET nota = EXCLUDED.nota, lancada_em = NOW()
       WHERE notas.manual = FALSE`,
      [av.rows[0].id, matricula_id, nota]);
  } catch (e) { console.error('Erro atualizar nota de desempenho:', e); }
}
app.post('/publico/portal/english-platform/progresso', autenticarResponsavel, async (req, res) => {
  try {
    const b = req.body || {};
    const alunoId = Number(b.aluno_id);
    const modulo = String(b.modulo_key || '').slice(0, 40);
    const atividade = Number.isFinite(Number(b.atividade_idx)) ? Number(b.atividade_idx) : 0;
    const estacao = String(b.estacao || '').slice(0, 40);
    if (!alunoId || !modulo || !estacao) return res.status(400).json({ erro: 'Dados incompletos.' });
    const pert = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!pert.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    let audio = (typeof b.audio_base64 === 'string' && b.audio_base64) ? b.audio_base64 : null;
    if (audio && audio.length > 4200000) audio = null; // ~3 MB máx. de áudio por estação (protege o banco)
    const mime = audio ? String(b.audio_mime || 'audio/webm').slice(0, 40) : null;
    const respostas = (b.respostas && typeof b.respostas === 'object') ? b.respostas : {};
    const up = await pool.query(
      `INSERT INTO english_platform_progresso (aluno_id, modulo_key, atividade_idx, estacao, concluida, respostas, atualizado_em)
       VALUES ($1,$2,$3,$4,$5,$6,NOW())
       ON CONFLICT (aluno_id, modulo_key, atividade_idx, estacao) DO UPDATE SET
         concluida = EXCLUDED.concluida,
         respostas = EXCLUDED.respostas,
         atualizado_em = NOW()
       RETURNING id`,
      [alunoId, modulo, atividade, estacao, b.concluida !== false, JSON.stringify(respostas)]);
    if (audio && up.rows.length) {
      await pool.query(
        `INSERT INTO english_platform_audio (progresso_id, audio_base64, audio_mime, atualizado_em)
         VALUES ($1,$2,$3,NOW())
         ON CONFLICT (progresso_id) DO UPDATE SET audio_base64 = EXCLUDED.audio_base64, audio_mime = EXCLUDED.audio_mime, atualizado_em = NOW()`,
        [up.rows[0].id, audio, mime]);
    }
    // nota de desempenho agora é lançada manualmente (tela Notas da Plataforma), não mais no salvamento
    res.json({ ok: true });
  } catch (e) { console.error('Erro salvar progresso EP:', e); res.status(500).json({ erro: 'Erro ao salvar o progresso.' }); }
});
app.get('/publico/portal/english-platform/progresso', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.query.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'aluno_id é obrigatório.' });
    const pert = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!pert.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const r = await pool.query(
      `SELECT modulo_key, atividade_idx, estacao, concluida, (EXISTS (SELECT 1 FROM english_platform_audio ea WHERE ea.progresso_id = english_platform_progresso.id)) AS tem_audio, atualizado_em
         FROM english_platform_progresso WHERE aluno_id = $1`, [alunoId]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro carregar progresso EP:', e); res.status(500).json({ erro: 'Erro ao carregar o progresso.' }); }
});
app.get('/publico/portal/english-platform/relatorio', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.query.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'aluno_id é obrigatório.' });
    const pert = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!pert.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const r = await pool.query(
      `SELECT id, modulo_key, atividade_idx, estacao, concluida, respostas,
              (EXISTS (SELECT 1 FROM english_platform_audio ea WHERE ea.progresso_id = english_platform_progresso.id)) AS tem_audio, atualizado_em
         FROM english_platform_progresso
        WHERE aluno_id = $1
        ORDER BY modulo_key, atividade_idx, estacao`, [alunoId]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro relatório EP (pais):', e); res.status(500).json({ erro: 'Erro ao carregar o relatório.' }); }
});
// SVA: gravar conclusão da Atividade Programada Virtual (aluno via responsável).
app.post('/publico/portal/english-platform/sva-concluir', autenticarResponsavel, async (req, res) => {
  try {
    const b = req.body || {};
    const alunoId = Number(b.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'aluno_id é obrigatório.' });
    const pert = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!pert.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const modulo = (String(b.nivel || b.modulo_key || '').slice(0, 40)) || null;
    const turno = (String(b.turno || '').slice(0, 20)) || null;
    await pool.query(
      `INSERT INTO sva_conclusoes (aluno_id, modulo_key, turno, concluido_em)
       VALUES ($1,$2,$3,NOW())
       ON CONFLICT (aluno_id) DO UPDATE SET
         modulo_key = COALESCE(EXCLUDED.modulo_key, sva_conclusoes.modulo_key),
         turno = COALESCE(EXCLUDED.turno, sva_conclusoes.turno),
         concluido_em = NOW()`,
      [alunoId, modulo, turno]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro SVA concluir:', e); res.status(500).json({ erro: 'Erro ao registrar a conclusão.' }); }
});
// SVA: status de conclusão (para pintar o card em qualquer aparelho).
app.get('/publico/portal/english-platform/sva-status', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.query.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'aluno_id é obrigatório.' });
    const pert = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!pert.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const r = await pool.query(`SELECT concluido_em FROM sva_conclusoes WHERE aluno_id = $1`, [alunoId]);
    res.json({ concluido: r.rows.length > 0, concluido_em: r.rows[0] ? r.rows[0].concluido_em : null });
  } catch (e) { console.error('Erro SVA status:', e); res.status(500).json({ erro: 'Erro ao consultar.' }); }
});
app.get('/publico/portal/english-platform/progresso-audio/:id', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT ea.audio_base64, ea.audio_mime
         FROM english_platform_audio ea
         JOIN english_platform_progresso p ON p.id = ea.progresso_id
         JOIN aluno_responsavel ar ON ar.aluno_id = p.aluno_id
        WHERE ea.progresso_id = $1 AND ar.responsavel_id = $2`, [Number(req.params.id), req.responsavelId]);
    if (!r.rows.length || !r.rows[0].audio_base64) return res.status(404).json({ erro: 'Áudio não encontrado.' });
    res.json({ audio_base64: r.rows[0].audio_base64, audio_mime: r.rows[0].audio_mime || 'audio/webm' });
  } catch (e) { console.error('Erro áudio EP (pais):', e); res.status(500).json({ erro: 'Erro ao carregar o áudio.' }); }
});
app.post('/publico/portal/english-platform/solicitar', autenticarResponsavel, async (req, res) => {
  try {
    const ref = req.body && req.body.pagamento_ref ? String(req.body.pagamento_ref).slice(0, 120) : null;
    const valor = req.body && req.body.valor != null ? Number(req.body.valor) : null;
    // Filhos vinculados a este responsável (a solicitação abrange todos, pois o PIX é por família)
    const filhos = await pool.query(
      `SELECT aluno_id FROM aluno_responsavel WHERE responsavel_id = $1`, [req.responsavelId]);
    let pedidos = filhos.rows.map(f => f.aluno_id);
    if (Array.isArray(req.body && req.body.aluno_ids) && req.body.aluno_ids.length) {
      const permitidos = new Set(pedidos);
      pedidos = req.body.aluno_ids.map(Number).filter(id => permitidos.has(id));
    }
    if (!pedidos.length) return res.status(400).json({ erro: 'Nenhum aluno vinculado para solicitar acesso.' });
    for (const alunoId of pedidos) {
      // Já autorizado permanece autorizado; caso contrário (novo ou revogado) vira 'pendente'
      await pool.query(
        `INSERT INTO english_platform_acesso (aluno_id, status, solicitado_por, pago_em, pagamento_ref, valor)
         VALUES ($1,'pendente',$2, NOW(), $3, $4)
         ON CONFLICT (aluno_id) DO UPDATE SET
           status = CASE WHEN english_platform_acesso.status = 'autorizado' THEN 'autorizado' ELSE 'pendente' END,
           solicitado_por = EXCLUDED.solicitado_por,
           pago_em = NOW(),
           pagamento_ref = COALESCE(EXCLUDED.pagamento_ref, english_platform_acesso.pagamento_ref),
           valor = COALESCE(EXCLUDED.valor, english_platform_acesso.valor),
           atualizado_em = NOW()`,
        [alunoId, req.responsavelId, ref, (valor != null && !isNaN(valor)) ? valor : null]);
    }
    res.status(201).json({ ok: true, solicitados: pedidos.length, alunos: await statusEnglishPlatform(req.responsavelId) });
  } catch (e) { console.error('Erro EP solicitar:', e); res.status(500).json({ erro: 'Erro ao registrar a solicitação de acesso.' }); }
});

// English Platform · IA (assistente + dicionário). Proxy server-side para não expor a chave no navegador.
// Teto diário do assistente por responsável (anti-abuso de custo — item 6 da auditoria). Em memória.
const _epIaDia = new Map();
const EP_IA_LIMITE_DIA = Number(process.env.EP_IA_LIMITE_DIA || 120);
function epIaOkDia(respId) {
  const hoje = new Date().toISOString().slice(0, 10);
  const reg = _epIaDia.get(respId);
  if (!reg || reg.dia !== hoje) { _epIaDia.set(respId, { dia: hoje, n: 1 }); return true; }
  if (reg.n >= EP_IA_LIMITE_DIA) return false;
  reg.n++; return true;
}
// Só para responsáveis autenticados e com limite de uso. Configure ANTHROPIC_API_KEY no ambiente (Railway).
app.post('/publico/portal/assistant', autenticarAssistente, limiterIA, async (req, res) => {
  try {
    const key = process.env.ANTHROPIC_API_KEY;
    if (!key) return res.status(503).json({ erro: 'Assistente indisponível: falta configurar a chave da IA no servidor.' });
    const user = String((req.body && req.body.user) || '').slice(0, 2000);
    if (!user) return res.status(400).json({ erro: 'Mensagem vazia.' });
    // Item 6 da auditoria: o system prompt é definido AQUI (servidor), por modo — o cliente não o controla mais.
    if (!epIaOkDia(req.responsavelId)) return res.status(429).json({ erro: 'Limite diário do assistente atingido. Tente novamente amanhã.' });
    const modo = String((req.body && req.body.modo) || 'assistente');
    const nivel = String((req.body && req.body.nivel) || '').slice(0, 40).replace(/[\r\n]+/g, ' ');
    const SYS_ASSIST = "You are the friendly English tutor of CEMIC's English Platform." + (nivel ? " The student's level is " + nivel + "." : "") + " Help with English learning only: grammar, vocabulary, pronunciation, how to say things. Keep answers short and simple, matching the level. Reply in English and add a brief Portuguese note in parentheses when it helps a Brazilian learner. Be encouraging.";
    const SYS_DICT = "You are an English-Portuguese learner's dictionary. Return ONLY a JSON object, no markdown, with keys: word, ipa (IPA or empty), pos (part of speech), en (short English definition), pt (Brazilian Portuguese translation), example (one simple English sentence using the word). Keep it concise and level-appropriate.";
    const SYS_DIALOGO = "You are a translator for a Brazilian child or teen learning English. The student wrote a short family dialogue, usually in Portuguese. Translate it into natural, simple, level-appropriate English. Keep the dialogue layout: one line per speaker and keep any speaker labels or names. Output ONLY the English translation - no notes, no explanations, no markdown, no quotes.";
    const system = modo === 'dicionario' ? SYS_DICT : (modo === 'dialogo' ? SYS_DIALOGO : SYS_ASSIST);
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: process.env.EP_AI_MODEL || 'claude-sonnet-4-5',
        max_tokens: 1000,
        ...(system ? { system } : {}),
        messages: [{ role: 'user', content: user }]
      })
    });
    const data = await r.json();
    if (!r.ok) { console.error('Erro IA upstream:', data && data.error); return res.status(502).json({ erro: 'A IA não respondeu agora. Tente novamente.' }); }
    const text = (data.content || []).filter(b => b.type === 'text').map(b => b.text).join('\n').trim();
    res.json({ text });
  } catch (e) { console.error('Erro assistant:', e); res.status(500).json({ erro: 'Erro no assistente.' }); }
});

// ---------- English Platform · Prática de Diálogo (diálogos salvos por aluno) ----------
app.post('/publico/portal/english-platform/dialogos', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.body && req.body.aluno_id);
    const titulo = (String((req.body && req.body.titulo) || '').trim().slice(0, 120)) || 'Diálogo';
    const linhas = Array.isArray(req.body && req.body.linhas) ? req.body.linhas.slice(0, 60) : [];
    const trad = Array.isArray(req.body && req.body.trad) ? req.body.trad.slice(0, 60) : [];
    if (!alunoId || !linhas.length) return res.status(400).json({ erro: 'Diálogo inválido.' });
    const dono = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!dono.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const r = await pool.query(
      `INSERT INTO english_dialogos (aluno_id, titulo, conteudo) VALUES ($1, $2, $3::jsonb) RETURNING id, titulo, criado_em`,
      [alunoId, titulo, JSON.stringify({ linhas, trad })]);
    res.json({ ok: true, dialogo: r.rows[0] });
  } catch (e) { console.error('Erro salvar diálogo:', e); res.status(500).json({ erro: 'Erro ao salvar o diálogo.' }); }
});
app.get('/publico/portal/english-platform/dialogos', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.query.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'Aluno inválido.' });
    const dono = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, req.responsavelId]);
    if (!dono.rows.length) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const r = await pool.query(
      `SELECT id, titulo, criado_em,
              COALESCE(jsonb_array_length(conteudo->'linhas'), 0) AS falas,
              ((conteudo ? 'trad') AND COALESCE(jsonb_array_length(conteudo->'trad'), 0) > 0) AS traduzido
         FROM english_dialogos WHERE aluno_id = $1 ORDER BY criado_em DESC LIMIT 100`, [alunoId]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro listar diálogos:', e); res.status(500).json({ erro: 'Erro ao listar os diálogos.' }); }
});
app.get('/publico/portal/english-platform/dialogos/:id', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT d.id, d.titulo, d.conteudo, d.criado_em
         FROM english_dialogos d
         JOIN aluno_responsavel ar ON ar.aluno_id = d.aluno_id AND ar.responsavel_id = $2
        WHERE d.id = $1`, [Number(req.params.id), req.responsavelId]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Diálogo não encontrado.' });
    const row = r.rows[0]; const c = row.conteudo || {};
    res.json({ id: row.id, titulo: row.titulo, criado_em: row.criado_em, linhas: c.linhas || [], trad: c.trad || [] });
  } catch (e) { console.error('Erro abrir diálogo:', e); res.status(500).json({ erro: 'Erro ao abrir o diálogo.' }); }
});
app.delete('/publico/portal/english-platform/dialogos/:id', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `DELETE FROM english_dialogos WHERE id = $1 AND aluno_id IN (SELECT aluno_id FROM aluno_responsavel WHERE responsavel_id = $2) RETURNING id`,
      [Number(req.params.id), req.responsavelId]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Diálogo não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro excluir diálogo:', e); res.status(500).json({ erro: 'Erro ao excluir o diálogo.' }); }
});
// ---------- English Platform · painel do master ----------
app.get('/admin/english-platform/solicitacoes', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const filtro = ['pendente', 'autorizado', 'revogado'].includes(req.query.status) ? req.query.status : null;
    const params = [];
    let where = '';
    if (filtro) { params.push(filtro); where = 'WHERE ep.status = $1'; }
    const r = await pool.query(
      `SELECT ep.aluno_id, ep.status, ep.pago_em, ep.pagamento_ref, ep.valor,
              ep.autorizado_em, a.nome AS aluno_nome, a.codigo AS aluno_codigo,
              t.nome AS turma_nome, t.turno,
              r.nome AS solicitante_nome, r.cpf AS solicitante_cpf,
              u.nome AS autorizado_por_nome
         FROM english_platform_acesso ep
         JOIN alunos a ON a.id = ep.aluno_id
         LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
         LEFT JOIN turmas t ON t.id = m.turma_id
         LEFT JOIN responsaveis r ON r.id = ep.solicitado_por
         LEFT JOIN usuarios u ON u.id = ep.autorizado_por
         ${where}
        ORDER BY CASE ep.status WHEN 'pendente' THEN 0 WHEN 'autorizado' THEN 1 ELSE 2 END,
                 ep.pago_em DESC NULLS LAST, a.nome`, params);
    const contagem = await pool.query(
      `SELECT status, COUNT(*)::int AS n FROM english_platform_acesso GROUP BY status`);
    const cont = { pendente: 0, autorizado: 0, revogado: 0 };
    contagem.rows.forEach(x => { cont[x.status] = x.n; });
    res.json({ solicitacoes: r.rows, contagem: cont });
  } catch (e) { console.error('Erro EP solicitacoes:', e); res.status(500).json({ erro: 'Erro ao listar as solicitações.' }); }
});
// English Platform · busca de alunos para credenciamento DIRETO pelo master (v3.50).
// Diferente de /solicitacoes (que so mostra quem ja tem registro), aqui o master
// encontra QUALQUER aluno ativo — inclusive quem nunca pagou — e ve o status atual
// na plataforma, para autorizar direto pela rota /:alunoId/autorizar (que cria o
// registro ja como 'autorizado' quando nao existe). Um filho pode ter mais de uma
// matricula ativa; DISTINCT ON (a.id) garante uma linha por aluno (turma mais recente).
app.get('/admin/english-platform/alunos', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const busca = req.query.busca ? String(req.query.busca).trim() : '';
    const params = [];
    const cond = [`a.status = 'ativo'`];
    if (busca) {
      params.push(`%${busca}%`);
      cond.push(`(a.nome ILIKE $${params.length} OR a.codigo ILIKE $${params.length} OR a.cpf ILIKE $${params.length})`);
    }
    const where = `WHERE ${cond.join(' AND ')}`;
    const r = await pool.query(
      `SELECT sub.aluno_id, sub.aluno_nome, sub.aluno_codigo, sub.turma_nome, sub.turno,
              sub.english_platform_status, sub.autorizado_em, sub.pago_em
         FROM (
           SELECT DISTINCT ON (a.id)
                  a.id AS aluno_id, a.nome AS aluno_nome, a.codigo AS aluno_codigo,
                  t.nome AS turma_nome, t.turno,
                  COALESCE(ep.status, 'nenhum') AS english_platform_status,
                  ep.autorizado_em, ep.pago_em
             FROM alunos a
             LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
             LEFT JOIN turmas t ON t.id = m.turma_id
             LEFT JOIN english_platform_acesso ep ON ep.aluno_id = a.id
             ${where}
            ORDER BY a.id, m.id DESC
         ) sub
        ORDER BY sub.aluno_nome
        LIMIT 100`, params);
    res.json({ alunos: r.rows });
  } catch (e) { console.error('Erro EP alunos:', e); res.status(500).json({ erro: 'Erro ao listar os alunos para credenciamento.' }); }
});
app.post('/admin/english-platform/:alunoId/autorizar', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const alunoId = Number(req.params.alunoId);
    if (!alunoId) return res.status(400).json({ erro: 'Aluno inválido.' });
    const existe = await pool.query(`SELECT id FROM alunos WHERE id = $1`, [alunoId]);
    if (!existe.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    // Autoriza o pedido pago ou, se não houver, cria já autorizado (liberação manual pelo master)
    await pool.query(
      `INSERT INTO english_platform_acesso (aluno_id, status, autorizado_por, autorizado_em)
       VALUES ($1,'autorizado',$2, NOW())
       ON CONFLICT (aluno_id) DO UPDATE SET
         status = 'autorizado', autorizado_por = $2, autorizado_em = NOW(), atualizado_em = NOW()`,
      [alunoId, req.usuario.id]);
    res.json({ ok: true, aluno_id: alunoId, status: 'autorizado' });
  } catch (e) { console.error('Erro EP autorizar:', e); res.status(500).json({ erro: 'Erro ao autorizar o acesso.' }); }
});
app.post('/admin/english-platform/autorizar-lote', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const ids = Array.isArray(req.body && req.body.aluno_ids) ? req.body.aluno_ids.map(Number).filter(Boolean) : [];
    if (!ids.length) return res.status(400).json({ erro: 'Selecione ao menos um aluno.' });
    let n = 0;
    for (const alunoId of ids) {
      const e = await pool.query(`SELECT id FROM alunos WHERE id = $1`, [alunoId]);
      if (!e.rows.length) continue;
      await pool.query(
        `INSERT INTO english_platform_acesso (aluno_id, status, autorizado_por, autorizado_em)
         VALUES ($1,'autorizado',$2, NOW())
         ON CONFLICT (aluno_id) DO UPDATE SET
           status = 'autorizado', autorizado_por = $2, autorizado_em = NOW(), atualizado_em = NOW()`,
        [alunoId, req.usuario.id]);
      n++;
    }
    res.json({ ok: true, autorizados: n });
  } catch (e) { console.error('Erro EP autorizar-lote:', e); res.status(500).json({ erro: 'Erro ao autorizar em lote.' }); }
});
// SVA: relatório de todos os concluintes (gestão).
app.get('/admin/english-platform/sva-conclusoes', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.codigo, a.nome,
              t.nome AS turma, t.turno,
              n.nome AS nivel,
              s.modulo_key, s.concluido_em
         FROM sva_conclusoes s
         JOIN alunos a ON a.id = s.aluno_id
         LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
         LEFT JOIN turmas t ON t.id = m.turma_id
         LEFT JOIN niveis n ON n.id = t.nivel_id
        ORDER BY s.concluido_em DESC`);
    res.json({ total: r.rows.length, itens: r.rows });
  } catch (e) { console.error('Erro relatório SVA:', e); res.status(500).json({ erro: 'Erro ao carregar o relatório.' }); }
});
// SVA: importar/backfill de concluintes por lista de códigos (ALU-xxxx) ou CPFs (gestão).
app.post('/admin/english-platform/sva-conclusoes/importar', autenticar, somenteGestao, async (req, res) => {
  try {
    const b = req.body || {};
    const bruta = Array.isArray(b.lista) ? b.lista : String(b.lista || '').split(/[\s,;]+/);
    const turno = (String(b.turno || '').slice(0, 20)) || null;
    let quando = null;
    if (b.data) { const d = new Date(b.data); if (!isNaN(d.getTime())) quando = d.toISOString(); }
    const termos = [...new Set(bruta.map(x => String(x || '').trim()).filter(Boolean))];
    if (!termos.length) return res.status(400).json({ erro: 'Lista vazia.' });
    let inseridos = 0; const naoEncontrados = [];
    for (const termo of termos) {
      const cpf = termo.replace(/\D/g, '');
      let al = null;
      if (cpf.length === 11) {
        const r = await pool.query(`SELECT id FROM alunos WHERE regexp_replace(COALESCE(cpf,''),'\\D','','g') = $1 LIMIT 1`, [cpf]);
        al = r.rows[0];
      }
      if (!al) {
        const r = await pool.query(`SELECT id FROM alunos WHERE upper(codigo) = upper($1) LIMIT 1`, [termo]);
        al = r.rows[0];
      }
      if (!al) { naoEncontrados.push(termo); continue; }
      await pool.query(
        `INSERT INTO sva_conclusoes (aluno_id, turno, concluido_em)
         VALUES ($1,$2,COALESCE($3::timestamptz, NOW()))
         ON CONFLICT (aluno_id) DO UPDATE SET
           turno = COALESCE(EXCLUDED.turno, sva_conclusoes.turno),
           concluido_em = COALESCE($3::timestamptz, sva_conclusoes.concluido_em)`,
        [al.id, turno, quando]);
      inseridos++;
    }
    res.json({ ok: true, inseridos, naoEncontrados, total: termos.length });
  } catch (e) { console.error('Erro import SVA:', e); res.status(500).json({ erro: 'Erro ao importar.' }); }
});
app.get('/admin/english-platform/progresso/:alunoId', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const alunoId = Number(req.params.alunoId);
    const al = await pool.query(`SELECT id, nome, codigo FROM alunos WHERE id = $1`, [alunoId]);
    if (!al.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const r = await pool.query(
      `SELECT id, modulo_key, atividade_idx, estacao, concluida, respostas,
              (EXISTS (SELECT 1 FROM english_platform_audio ea WHERE ea.progresso_id = english_platform_progresso.id)) AS tem_audio, atualizado_em
         FROM english_platform_progresso
        WHERE aluno_id = $1
        ORDER BY modulo_key, atividade_idx, estacao`, [alunoId]);
    res.json({ aluno: al.rows[0], itens: r.rows });
  } catch (e) { console.error('Erro progresso EP (admin):', e); res.status(500).json({ erro: 'Erro ao carregar o progresso.' }); }
});
app.get('/admin/english-platform/progresso-audio/:id', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(`SELECT audio_base64, audio_mime FROM english_platform_audio WHERE progresso_id = $1`, [Number(req.params.id)]);
    if (!r.rows.length || !r.rows[0].audio_base64) return res.status(404).json({ erro: 'Áudio não encontrado.' });
    res.json({ audio_base64: r.rows[0].audio_base64, audio_mime: r.rows[0].audio_mime || 'audio/webm' });
  } catch (e) { console.error('Erro áudio EP (admin):', e); res.status(500).json({ erro: 'Erro ao carregar o áudio.' }); }
});
app.post('/admin/english-platform/reparar-conclusoes', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(
      `INSERT INTO english_platform_progresso (aluno_id, modulo_key, atividade_idx, estacao, concluida, respostas, atualizado_em)
       SELECT s.aluno_id, s.modulo_key, s.atividade_idx, 'atividade', TRUE, '{}'::jsonb, NOW()
         FROM (
           SELECT aluno_id, modulo_key, atividade_idx
             FROM english_platform_progresso
            WHERE estacao IN ('listening','pron','speaking','vocab','check') AND concluida = TRUE
            GROUP BY aluno_id, modulo_key, atividade_idx
           HAVING COUNT(DISTINCT estacao) = 5
         ) s
        WHERE NOT EXISTS (
          SELECT 1 FROM english_platform_progresso p
           WHERE p.aluno_id = s.aluno_id AND p.modulo_key = s.modulo_key
             AND p.atividade_idx = s.atividade_idx AND p.estacao = 'atividade' AND p.concluida = TRUE
        )
       ON CONFLICT (aluno_id, modulo_key, atividade_idx, estacao)
       DO UPDATE SET concluida = TRUE, atualizado_em = NOW()
       RETURNING aluno_id`);
    res.json({ ok: true, reparadas: r.rowCount });
  } catch (e) { console.error('Erro reparar conclusões EP:', e); res.status(500).json({ erro: 'Erro ao reparar as conclusões.' }); }
});
app.get('/admin/english-platform/conclusao', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const turmaId = Number(req.query.turma_id);
    if (!turmaId) return res.status(400).json({ erro: 'turma_id é obrigatório.' });
    const tu = await pool.query(`SELECT nome FROM turmas WHERE id = $1`, [turmaId]);
    const r = await pool.query(
      `WITH conclu AS (
         SELECT aluno_id FROM english_platform_progresso
          WHERE concluida = TRUE AND estacao IN ('listening','pron','speaking','vocab','check')
          GROUP BY aluno_id, modulo_key, atividade_idx
         HAVING COUNT(DISTINCT estacao) = 5
       )
       SELECT a.nome, a.codigo, (a.id IN (SELECT aluno_id FROM conclu)) AS concluida,
              (a.id IN (SELECT aluno_id FROM sva_conclusoes)) AS sva
         FROM alunos a
         JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa' AND m.turma_id = $1
        ORDER BY a.nome`, [turmaId]);
    res.json({ turma: (tu.rows[0] || {}).nome || '', itens: r.rows });
  } catch (e) { console.error('Erro conclusão EP (admin):', e); res.status(500).json({ erro: 'Erro ao montar o relatório de conclusão.' }); }
});
// Fonte única do Relatório de Atividades da EP (usada pelo admin e pelo Portal do Professor).
// Espelha o cronograma da própria plataforma: semana 1 em START_DATE, +7 dias por semana, idx = semana-1.
async function dadosAtividadesEP(turmaId) {
  const ti = await pool.query(
    `SELECT t.id, t.nome, t.turno, t.semestre, c.nome AS curso_nome, n.nome AS nivel_nome,
            COALESCE(t.plataforma_modulo, n.plataforma_modulo) AS modulo_key
       FROM turmas t
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
      WHERE t.id = $1`, [turmaId]);
  if (!ti.rows.length) return null;
  const turma = ti.rows[0];
  const moduloKey = turma.modulo_key;
  const al = await pool.query(
    `SELECT a.id AS aluno_id, a.nome, a.codigo
       FROM alunos a
       JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa' AND m.turma_id = $1
      ORDER BY a.nome`, [turmaId]);
  let conclusoes = [], maxIdx = -1;
  if (moduloKey) {
    const cc = await pool.query(
      `SELECT p.aluno_id, p.atividade_idx,
              to_char(MAX(p.atualizado_em) AT TIME ZONE 'America/Fortaleza','YYYY-MM-DD') AS em
         FROM english_platform_progresso p
         JOIN matriculas m ON m.aluno_id = p.aluno_id AND m.status = 'ativa' AND m.turma_id = $1
        WHERE p.modulo_key = $2
          AND p.estacao IN ('listening','pron','speaking','vocab','check')
          AND p.concluida = TRUE
        GROUP BY p.aluno_id, p.atividade_idx
       HAVING COUNT(DISTINCT p.estacao) = 5`, [turmaId, moduloKey]);
    conclusoes = cc.rows;
    const mx = await pool.query(
      `SELECT MAX(atividade_idx) AS mx FROM english_platform_progresso WHERE modulo_key = $1`, [moduloKey]);
    if (mx.rows[0].mx !== null && mx.rows[0].mx !== undefined) maxIdx = Number(mx.rows[0].mx);
  }
  const startDate = await getConfig('ep_start_date', '2026-08-09');   // = START_DATE da plataforma
  const hoje = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Fortaleza' }); // YYYY-MM-DD
  const N_MAX = 20; // N_UNITS*2 na plataforma
  const addDays = (iso, d) => { const dt = new Date(iso + 'T12:00:00Z'); dt.setUTCDate(dt.getUTCDate() + d); return dt.toISOString().slice(0, 10); };
  let liberadas = 0;
  for (let w = 1; w <= N_MAX; w++) { if (addDays(startDate, (w - 1) * 7) <= hoje) liberadas++; }
  let W = Math.max(liberadas, maxIdx + 1, 1);
  if (W > N_MAX) W = N_MAX;
  const semanas = [];
  for (let w = 1; w <= W; w++) {
    const data = addDays(startDate, (w - 1) * 7);
    semanas.push({ idx: w - 1, week: w, data, futura: data > hoje });
  }
  return { turma, alunos: al.rows, conclusoes, semanas, start_date: startDate, hoje };
}
app.get('/admin/english-platform/atividades', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const turmaId = Number(req.query.turma_id);
    if (!turmaId) return res.status(400).json({ erro: 'turma_id é obrigatório.' });
    const dados = await dadosAtividadesEP(turmaId);
    if (!dados) return res.status(404).json({ erro: 'Turma não encontrada.' });
    res.json(dados);
  } catch (e) { console.error('Erro relatório atividades EP (admin):', e); res.status(500).json({ erro: 'Erro ao montar o relatório de atividades.' }); }
});
app.post('/admin/english-platform/:alunoId/revogar', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const alunoId = Number(req.params.alunoId);
    if (!alunoId) return res.status(400).json({ erro: 'Aluno inválido.' });
    const r = await pool.query(
      `UPDATE english_platform_acesso
          SET status = 'revogado', autorizado_por = NULL, autorizado_em = NULL, atualizado_em = NOW()
        WHERE aluno_id = $1 RETURNING aluno_id`, [alunoId]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Este aluno não tem solicitação de acesso.' });
    res.json({ ok: true, aluno_id: alunoId, status: 'revogado' });
  } catch (e) { console.error('Erro EP revogar:', e); res.status(500).json({ erro: 'Erro ao revogar o acesso.' }); }
});

// ---------- Avisos (coordenação publica; pais leem no portal) ----------
app.post('/admin/avisos', autenticar, somenteGestao, async (req, res) => {
  try {
    const escopo = ['geral', 'turma', 'aluno'].includes(req.body.escopo) ? req.body.escopo : 'geral';
    const titulo = String(req.body.titulo || '').trim();
    const mensagem = String(req.body.mensagem || '').trim();
    if (!titulo) return res.status(400).json({ erro: 'Informe o título.' });
    if (!mensagem) return res.status(400).json({ erro: 'Informe a mensagem.' });
    let turmaId = null, alunoId = null;
    if (escopo === 'turma') { turmaId = Number(req.body.turma_id) || null; if (!turmaId) return res.status(400).json({ erro: 'Selecione a turma.' }); }
    if (escopo === 'aluno') { alunoId = Number(req.body.aluno_id) || null; if (!alunoId) return res.status(400).json({ erro: 'Selecione o aluno.' }); }
    const r = await pool.query(
      `INSERT INTO avisos (autor_id, escopo, turma_id, aluno_id, titulo, mensagem)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [req.usuario.id, escopo, turmaId, alunoId, titulo, mensagem]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST avisos:', e); res.status(500).json({ erro: 'Erro ao publicar o aviso.' }); }
});

app.get('/admin/avisos', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT av.id, av.escopo, av.titulo, av.mensagem, av.criado_em, av.turma_id, av.aluno_id,
              t.nome AS turma_nome, a.nome AS aluno_nome, u.nome AS autor_nome
       FROM avisos av
       LEFT JOIN turmas t ON t.id = av.turma_id
       LEFT JOIN alunos a ON a.id = av.aluno_id
       LEFT JOIN usuarios u ON u.id = av.autor_id
       ORDER BY av.criado_em DESC LIMIT 200`);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET avisos:', e); res.status(500).json({ erro: 'Erro ao listar avisos.' }); }
});

app.delete('/admin/avisos/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM avisos WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Aviso não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE avisos:', e); res.status(500).json({ erro: 'Erro ao remover o aviso.' }); }
});

app.get('/publico/portal/aluno/:id/avisos', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    const vinc = await pool.query(
      `SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`,
      [req.responsavelId, alunoId]);
    if (!vinc.rows.length) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const r = await pool.query(
      `SELECT av.id, av.escopo, av.titulo, av.mensagem, av.criado_em, t.nome AS turma_nome
       FROM avisos av
       LEFT JOIN turmas t ON t.id = av.turma_id
       WHERE av.escopo = 'geral'
          OR (av.escopo = 'aluno' AND av.aluno_id = $1)
          OR (av.escopo = 'turma' AND av.turma_id IN (
                SELECT turma_id FROM matriculas WHERE aluno_id = $1 AND status = 'ativa'))
       ORDER BY av.criado_em DESC LIMIT 100`, [alunoId]);
    res.json(r.rows);
  } catch (e) { console.error('Erro portal avisos:', e); res.status(500).json({ erro: 'Erro ao carregar os avisos.' }); }
});

// ---------- Declaração de Vínculo verificável ----------
app.post('/publico/portal/aluno/:id/declaracao', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    const vinc = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`, [req.responsavelId, alunoId]);
    if (!vinc.rows.length) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const dr = await pool.query(
      `SELECT a.nome, a.cpf, t.turno, t.semestre, n.nome AS nivel_nome
       FROM alunos a
       LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
       LEFT JOIN turmas t ON t.id = m.turma_id
       LEFT JOIN niveis n ON n.id = t.nivel_id
       WHERE a.id = $1 LIMIT 1`, [alunoId]);
    const d = dr.rows[0];
    if (!d) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const curso = 'Língua e Cultura Inglesa';
    let codigo, ok = false;
    for (let i = 0; i < 6 && !ok; i++) {
      codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(`SELECT 1 FROM declaracoes WHERE codigo = $1`, [codigo]);
      if (!ex.rows.length) ok = true;
    }
    const ins = await pool.query(
      `INSERT INTO declaracoes (codigo, tipo, aluno_id, aluno_nome, aluno_cpf, curso, modulo, turno, semestre, responsavel_id)
       VALUES ($1, 'vinculo', $2, $3, $4, $5, $6, $7, $8, $9) RETURNING codigo, emitida_em`,
      [codigo, alunoId, d.nome, d.cpf, curso, d.nivel_nome || null, d.turno || null, d.semestre || null, req.responsavelId]);
    res.status(201).json({
      codigo: ins.rows[0].codigo, emitida_em: ins.rows[0].emitida_em,
      aluno_nome: d.nome, aluno_cpf: d.cpf, curso, modulo: d.nivel_nome || null, turno: d.turno || null, semestre: d.semestre || null
    });
  } catch (e) { console.error('Erro gerar declaração:', e); res.status(500).json({ erro: 'Erro ao gerar a declaração.' }); }
});


// ============================================================
// JUSTIFICATIVA DE FALTAS (Portal dos Pais -> Pedagógico -> chamada)
const JUSTIF_MIMES = { 'image/jpeg': 1, 'image/png': 1, 'image/webp': 1, 'image/gif': 1, 'application/pdf': 1 };
const JUSTIF_MAX_BYTES = 5 * 1024 * 1024;
const JUSTIF_MAX_ARQ = 5;

// Portal dos Pais: enviar justificativa de falta
app.post('/publico/portal/aluno/:id/justificativas', autenticarResponsavel, async (req, res) => {
  const client = await pool.connect();
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) { client.release(); return res.status(403).json({ erro: 'Acesso negado a este aluno.' }); }
    const dataFalta = String(req.body.data_falta || '').slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dataFalta)) { client.release(); return res.status(400).json({ erro: 'Informe a data da falta.' }); }
    if (new Date(dataFalta) > new Date(new Date().toDateString())) { client.release(); return res.status(400).json({ erro: 'A data da falta não pode ser futura.' }); }
    const descricao = String(req.body.descricao || '').trim() || null;
    const arquivos = Array.isArray(req.body.arquivos) ? req.body.arquivos.slice(0, JUSTIF_MAX_ARQ) : [];
    if (!descricao && !arquivos.length) { client.release(); return res.status(400).json({ erro: 'Anexe um documento (PDF ou imagem) ou descreva a justificativa.' }); }
    for (const f of arquivos) {
      if (!JUSTIF_MIMES[f.mime]) { client.release(); return res.status(400).json({ erro: `Formato não permitido: ${f.nome || f.mime}. Aceitos: imagem (JPG, PNG, WEBP, GIF) e PDF.` }); }
      const bytes = Buffer.byteLength(String(f.base64 || ''), 'base64');
      if (bytes > JUSTIF_MAX_BYTES) { client.release(); return res.status(400).json({ erro: `O arquivo ${f.nome || ''} excede o limite de 5 MB.` }); }
    }
    await client.query('BEGIN');
    const jr = await client.query(
      `INSERT INTO justificativas_falta (aluno_id, responsavel_id, data_falta, descricao, status)
       VALUES ($1,$2,$3,$4,'pendente') RETURNING id, criada_em`,
      [alunoId, req.responsavelId, dataFalta, descricao]);
    const jid = jr.rows[0].id;
    for (const f of arquivos) {
      const buf = Buffer.from(String(f.base64 || ''), 'base64');
      await client.query(
        `INSERT INTO justificativa_arquivos (justificativa_id, nome, mime, tamanho, conteudo) VALUES ($1,$2,$3,$4,$5)`,
        [jid, (f.nome || 'documento').slice(0, 180), f.mime, buf.length, buf]);
    }
    await client.query('COMMIT'); client.release();
    res.status(201).json({ id: jid, status: 'pendente', criada_em: jr.rows[0].criada_em });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {}); client.release();
    console.error('Erro criar justificativa:', e); res.status(500).json({ erro: 'Erro ao enviar a justificativa.' });
  }
});

// Portal dos Pais: listar as justificativas do aluno (com status/resposta)
app.get('/publico/portal/aluno/:id/justificativas', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const r = await pool.query(
      `SELECT j.id, j.data_falta, j.descricao, j.status, j.observacao_gestao, j.analisada_em, j.criada_em,
              COALESCE(json_agg(json_build_object('id', a.id, 'nome', a.nome, 'mime', a.mime)) FILTER (WHERE a.id IS NOT NULL), '[]') AS arquivos
       FROM justificativas_falta j
       LEFT JOIN justificativa_arquivos a ON a.justificativa_id = j.id
       WHERE j.aluno_id = $1
       GROUP BY j.id
       ORDER BY j.criada_em DESC`, [alunoId]);
    res.json(r.rows);
  } catch (e) { console.error('Erro listar justificativas (portal):', e); res.status(500).json({ erro: 'Erro ao carregar as justificativas.' }); }
});

// Portal dos Pais: baixar o documento anexado (somente o responsável vinculado)
app.get('/publico/portal/justificativas/:jid/arquivo/:aid', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.nome, a.mime, a.conteudo, j.aluno_id
       FROM justificativa_arquivos a JOIN justificativas_falta j ON j.id = a.justificativa_id
       WHERE a.id = $1 AND a.justificativa_id = $2`, [Number(req.params.aid), Number(req.params.jid)]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Arquivo não encontrado.' });
    if (!(await vinculoOk(req.responsavelId, r.rows[0].aluno_id))) return res.status(403).json({ erro: 'Acesso negado.' });
    const f = r.rows[0];
    res.setHeader('Content-Type', f.mime);
    res.setHeader('Content-Disposition', `inline; filename*=UTF-8''${encodeURIComponent(f.nome)}`);
    res.send(f.conteudo);
  } catch (e) { console.error('Erro baixar anexo justificativa (portal):', e); res.status(500).json({ erro: 'Erro ao baixar o arquivo.' }); }
});

// Pedagógico (Gestão): listar justificativas (padrão: pendentes)
app.get('/admin/justificativas', autenticar, somenteGestao, async (req, res) => {
  try {
    const status = String(req.query.status || 'pendente').trim();
    const cond = []; const params = [];
    if (status && status !== 'todas') { params.push(status); cond.push(`j.status = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(
      `SELECT j.id, j.data_falta, j.descricao, j.status, j.observacao_gestao, j.analisada_em, j.criada_em,
              al.id AS aluno_id, al.nome AS aluno_nome, resp.nome AS responsavel_nome,
              t.nome AS turma_nome, t.turno, n.nome AS nivel_nome,
              COALESCE(json_agg(json_build_object('id', a.id, 'nome', a.nome, 'mime', a.mime)) FILTER (WHERE a.id IS NOT NULL), '[]') AS arquivos
       FROM justificativas_falta j
       JOIN alunos al ON al.id = j.aluno_id
       LEFT JOIN responsaveis resp ON resp.id = j.responsavel_id
       LEFT JOIN matriculas m ON m.aluno_id = al.id AND m.status = 'ativa'
       LEFT JOIN turmas t ON t.id = m.turma_id
       LEFT JOIN niveis n ON n.id = t.nivel_id
       LEFT JOIN justificativa_arquivos a ON a.justificativa_id = j.id
       ${where}
       GROUP BY j.id, al.id, al.nome, resp.nome, t.nome, t.turno, n.nome
       ORDER BY (j.status = 'pendente') DESC, j.criada_em DESC`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro listar justificativas (admin):', e); res.status(500).json({ erro: 'Erro ao carregar as justificativas.' }); }
});

// Pedagógico (Gestão): baixar o documento anexado
app.get('/admin/justificativas/:jid/arquivo/:aid', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT nome, mime, conteudo FROM justificativa_arquivos WHERE id = $1 AND justificativa_id = $2`,
      [Number(req.params.aid), Number(req.params.jid)]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Arquivo não encontrado.' });
    const f = r.rows[0];
    res.setHeader('Content-Type', f.mime);
    res.setHeader('Content-Disposition', `inline; filename*=UTF-8''${encodeURIComponent(f.nome)}`);
    res.send(f.conteudo);
  } catch (e) { console.error('Erro baixar anexo justificativa (admin):', e); res.status(500).json({ erro: 'Erro ao baixar o arquivo.' }); }
});

// Pedagógico (Gestão): deferir ou indeferir — ao deferir, vincula à falta já lançada
app.post('/admin/justificativas/:id/analisar', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const jid = Number(req.params.id);
    const decisao = String(req.body.decisao || '').trim();
    if (!['deferida', 'indeferida'].includes(decisao)) { client.release(); return res.status(400).json({ erro: 'Decisão inválida.' }); }
    const observacao = String(req.body.observacao || '').trim() || null;
    await client.query('BEGIN');
    const up = await client.query(
      `UPDATE justificativas_falta
          SET status = $1, observacao_gestao = $2, analisada_por = $3, analisada_em = NOW()
        WHERE id = $4 RETURNING id`,
      [decisao, observacao, req.usuario.id, jid]);
    if (!up.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Justificativa não encontrada.' }); }
    let vinculada = 0;
    if (decisao === 'deferida') {
      const link = await client.query(
        `UPDATE frequencias f
            SET justificada = TRUE, justificativa_falta_id = j.id
           FROM matriculas m, aulas au, justificativas_falta j
          WHERE j.id = $1 AND f.matricula_id = m.id AND m.aluno_id = j.aluno_id
            AND f.aula_id = au.id AND au.data = j.data_falta AND f.presente = FALSE
        RETURNING f.id`, [jid]);
      vinculada = link.rows.length;
    } else {
      await client.query(
        `UPDATE frequencias SET justificada = FALSE, justificativa_falta_id = NULL WHERE justificativa_falta_id = $1`, [jid]);
    }
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, status: decisao, faltas_vinculadas: vinculada });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {}); client.release();
    console.error('Erro analisar justificativa:', e); res.status(500).json({ erro: 'Erro ao registrar a análise.' });
  }
});

// ============================================================
// PORTAL DO PROFESSOR
// ============================================================
const somenteProfessor = exigirPerfil('professor', 'master', 'secretaria');

// ============================================================
// Prova de Recuperacao / 2a Chamada (v4.12)
// ============================================================
async function turmaDaProva(provaId){
  const r = await pool.query('SELECT turma_id FROM provas_recuperacao WHERE id = $1', [provaId]);
  return r.rows.length ? r.rows[0].turma_id : null;
}
const PROVA_MIMES_AUDIO = { 'audio/webm':1,'audio/mpeg':1,'audio/mp4':1,'audio/ogg':1,'audio/wav':1,'audio/x-m4a':1,'audio/aac':1,'audio/3gpp':1 };
const PROVA_AUDIO_MAX = 4 * 1024 * 1024;

app.get('/professor/turmas/:id/avaliacoes-base', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma nao vinculada ao seu cadastro.' });
    const r = await pool.query('SELECT id, nome, peso, bimestre FROM avaliacoes WHERE turma_id = $1 AND COALESCE(substitui_avaliacao_id,0) = 0 ORDER BY bimestre NULLS FIRST, id', [req.params.id]);
    res.json(r.rows);
  } catch(e){ console.error('Erro avaliacoes prof:', e); res.status(500).json({ erro: 'Erro ao listar avaliacoes.' }); }
});

app.get('/professor/turmas/:id/provas-recuperacao', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma nao vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT p.id, p.titulo, p.status, p.bimestre, p.nota_maxima, p.substitui_avaliacao_id, p.criado_em,
              (SELECT COUNT(*)::int FROM prova_questoes q WHERE q.prova_id = p.id) AS n_questoes,
              (SELECT COUNT(*)::int FROM prova_alunos a WHERE a.prova_id = p.id) AS n_alunos,
              (SELECT COUNT(*)::int FROM prova_alunos a WHERE a.prova_id = p.id AND a.status='respondida') AS n_respondidas,
              (SELECT COUNT(*)::int FROM prova_alunos a WHERE a.prova_id = p.id AND a.status='corrigida') AS n_corrigidas
       FROM provas_recuperacao p WHERE p.turma_id = $1 ORDER BY p.criado_em DESC`, [req.params.id]);
    res.json(r.rows);
  } catch(e){ console.error('Erro listar provas:', e); res.status(500).json({ erro: 'Erro ao listar provas.' }); }
});

app.post('/professor/turmas/:id/provas-recuperacao', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma nao vinculada ao seu cadastro.' });
    const bimestre = Number(req.body.bimestre) || 2;
    const titulo = (req.body.titulo || 'Recuperacao / 2a Chamada').trim();
    const substitui = req.body.substitui_avaliacao_id ? Number(req.body.substitui_avaliacao_id) : null;
    if (substitui) { const t = await turmaDaAvaliacao(substitui); if (Number(t) !== Number(req.params.id)) return res.status(400).json({ erro: 'A avaliacao a ser substituida nao e desta turma.' }); }
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `INSERT INTO provas_recuperacao (turma_id, professor_id, substitui_avaliacao_id, bimestre, titulo, criada_por)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, [req.params.id, prof, substitui, bimestre, titulo, req.usuario.nome || null]);
    res.status(201).json({ id: r.rows[0].id });
  } catch(e){ console.error('Erro criar prova:', e); res.status(500).json({ erro: 'Erro ao criar a prova.' }); }
});

app.get('/professor/provas-recuperacao/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Prova de turma nao vinculada ao seu cadastro.' });
    const p = (await pool.query('SELECT * FROM provas_recuperacao WHERE id = $1', [req.params.id])).rows[0];
    const questoes = (await pool.query('SELECT id, ordem, tipo, enunciado, pontos, opcoes, gabarito FROM prova_questoes WHERE prova_id = $1 ORDER BY ordem', [req.params.id])).rows;
    const alunos = (await pool.query(
      `SELECT pa.matricula_id, pa.aluno_id, pa.status, pa.nota_final, a.nome, a.codigo
       FROM prova_alunos pa JOIN alunos a ON a.id = pa.aluno_id WHERE pa.prova_id = $1 ORDER BY a.nome`, [req.params.id])).rows;
    res.json({ prova: p, questoes, alunos });
  } catch(e){ console.error('Erro detalhe prova:', e); res.status(500).json({ erro: 'Erro ao abrir a prova.' }); }
});

app.delete('/professor/provas-recuperacao/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const head = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!head) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (head.status !== 'rascunho') return res.status(400).json({ erro: 'Prova ja liberada nao pode ser excluida.' });
    await pool.query('DELETE FROM provas_recuperacao WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch(e){ console.error('Erro excluir prova:', e); res.status(500).json({ erro: 'Erro ao excluir a prova.' }); }
});

app.put('/professor/provas-recuperacao/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const p = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (p.status !== 'rascunho') return res.status(400).json({ erro: 'A prova ja foi liberada; nao pode ser editada.' });
    const titulo = (req.body.titulo || 'Recuperacao / 2a Chamada').trim();
    const bimestre = Number(req.body.bimestre) || 2;
    const substitui = req.body.substitui_avaliacao_id ? Number(req.body.substitui_avaliacao_id) : null;
    if (substitui) { const t = await turmaDaAvaliacao(substitui); if (Number(t) !== Number(turma)) return res.status(400).json({ erro: 'A avaliacao a ser substituida nao e desta turma.' }); }
    await pool.query('UPDATE provas_recuperacao SET titulo=$1, bimestre=$2, substitui_avaliacao_id=$3 WHERE id=$4',[titulo,bimestre,substitui,req.params.id]);
    res.json({ ok: true });
  } catch(e){ console.error('Erro atualizar prova:', e); res.status(500).json({ erro: 'Erro ao atualizar a prova.' }); }
});

app.post('/professor/provas-recuperacao/:id/questoes', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) { return res.status(404).json({ erro: 'Prova nao encontrada.' }); }
    if (!await podeTurma(req, turma)) { return res.status(403).json({ erro: 'Sem acesso a esta prova.' }); }
    const head = (await pool.query('SELECT status, nota_maxima FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (head.status !== 'rascunho') { return res.status(400).json({ erro: 'A prova ja foi liberada; nao pode ser editada.' }); }
    const qs = Array.isArray(req.body.questoes) ? req.body.questoes : [];
    if (!qs.length) { return res.status(400).json({ erro: 'Inclua ao menos uma questao.' }); }
    let soma = 0;
    for (let i = 0; i < qs.length; i++) {
      const q = qs[i];
      if (!['multipla','descritiva','audio'].includes(q.tipo)) { return res.status(400).json({ erro: 'Questao ' + (i+1) + ': tipo invalido.' }); }
      if (!(q.enunciado||'').trim()) { return res.status(400).json({ erro: 'Questao ' + (i+1) + ': informe o enunciado.' }); }
      const pts = Number(q.pontos); if (!(pts > 0)) { return res.status(400).json({ erro: 'Questao ' + (i+1) + ': pontuacao invalida.' }); }
      soma += pts;
      if (q.tipo === 'multipla') {
        const ops = Array.isArray(q.opcoes) ? q.opcoes.filter(o => (o && (o.texto||'').trim())) : [];
        if (ops.length < 2) { return res.status(400).json({ erro: 'Questao ' + (i+1) + ': multipla escolha precisa de pelo menos 2 opcoes.' }); }
        if (!(Number.isInteger(q.gabarito) && q.gabarito >= 0 && q.gabarito < ops.length)) { return res.status(400).json({ erro: 'Questao ' + (i+1) + ': marque a opcao correta (gabarito).' }); }
      }
    }
    if (Math.abs(soma - Number(head.nota_maxima)) > 0.001) { return res.status(400).json({ erro: 'A soma das pontuacoes deve ser ' + Number(head.nota_maxima) + ' (atual: ' + soma + ').' }); }
    await client.query('BEGIN');
    await client.query('DELETE FROM prova_questoes WHERE prova_id = $1', [req.params.id]);
    for (let i = 0; i < qs.length; i++) {
      const q = qs[i], isMc = q.tipo === 'multipla';
      const ops = isMc ? q.opcoes.filter(o => (o && (o.texto||'').trim())).map(o => ({ texto: String(o.texto).trim() })) : null;
      await client.query(
        `INSERT INTO prova_questoes (prova_id, ordem, tipo, enunciado, pontos, opcoes, gabarito)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [req.params.id, i+1, q.tipo, String(q.enunciado).trim(), Number(q.pontos), ops ? JSON.stringify(ops) : null, isMc ? Number(q.gabarito) : null]);
    }
    await client.query('COMMIT');
    res.json({ ok: true, total: qs.length, soma });
  } catch(e){ await client.query('ROLLBACK').catch(()=>{}); console.error('Erro salvar questoes:', e); res.status(500).json({ erro: 'Erro ao salvar as questoes.' }); }
  finally { client.release(); }
});

app.post('/professor/provas-recuperacao/:id/questoes/add', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const head = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!head) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (head.status !== 'rascunho') return res.status(400).json({ erro: 'A prova ja foi liberada; nao pode ser editada.' });
    const tipo = ['multipla','descritiva','audio'].includes(req.body.tipo) ? req.body.tipo : 'multipla';
    const ord = (await pool.query('SELECT COALESCE(MAX(ordem),0)+1 AS n FROM prova_questoes WHERE prova_id=$1',[req.params.id])).rows[0].n;
    const opcoes = tipo === 'multipla' ? JSON.stringify([{texto:''},{texto:''}]) : null;
    const gab = tipo === 'multipla' ? 0 : null;
    const r = await pool.query(
      `INSERT INTO prova_questoes (prova_id, ordem, tipo, enunciado, pontos, opcoes, gabarito)
       VALUES ($1,$2,$3,'',1,$4,$5) RETURNING id, ordem`, [req.params.id, ord, tipo, opcoes, gab]);
    res.status(201).json(r.rows[0]);
  } catch(e){ console.error('Erro add questao:', e); res.status(500).json({ erro: 'Erro ao adicionar a questao.' }); }
});

app.put('/professor/provas-recuperacao/:id/questoes/:qid', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const head = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!head) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (head.status !== 'rascunho') return res.status(400).json({ erro: 'A prova ja foi liberada; nao pode ser editada.' });
    const tipo = ['multipla','descritiva','audio'].includes(req.body.tipo) ? req.body.tipo : 'descritiva';
    const enunciado = (req.body.enunciado || '').toString().slice(0, 4000);
    let pontos = Number(req.body.pontos); if (!(pontos >= 0)) pontos = 0;
    let opcoes = null, gab = null;
    if (tipo === 'multipla') {
      const ops = Array.isArray(req.body.opcoes) ? req.body.opcoes.map(o => ({ texto: (o && o.texto != null ? String(o.texto) : '').slice(0, 500) })) : [];
      opcoes = JSON.stringify(ops.length ? ops : [{texto:''},{texto:''}]);
      gab = Number.isInteger(req.body.gabarito) ? req.body.gabarito : 0;
    }
    const upd = await pool.query(
      `UPDATE prova_questoes SET tipo=$1, enunciado=$2, pontos=$3, opcoes=$4, gabarito=$5
       WHERE id=$6 AND prova_id=$7 RETURNING id`, [tipo, enunciado, pontos, opcoes, gab, req.params.qid, req.params.id]);
    if (!upd.rows.length) return res.status(404).json({ erro: 'Questao nao encontrada.' });
    res.json({ ok: true });
  } catch(e){ console.error('Erro editar questao:', e); res.status(500).json({ erro: 'Erro ao salvar a questao.' }); }
});

app.delete('/professor/provas-recuperacao/:id/questoes/:qid', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const head = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!head) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (head.status !== 'rascunho') return res.status(400).json({ erro: 'A prova ja foi liberada; nao pode ser editada.' });
    await pool.query('DELETE FROM prova_questoes WHERE id=$1 AND prova_id=$2', [req.params.qid, req.params.id]);
    res.json({ ok: true });
  } catch(e){ console.error('Erro excluir questao:', e); res.status(500).json({ erro: 'Erro ao excluir a questao.' }); }
});

app.post('/professor/provas-recuperacao/:id/alunos', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) { return res.status(404).json({ erro: 'Prova nao encontrada.' }); }
    if (!await podeTurma(req, turma)) { return res.status(403).json({ erro: 'Sem acesso a esta prova.' }); }
    const head = (await pool.query('SELECT status FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (head.status !== 'rascunho') { return res.status(400).json({ erro: 'A prova ja foi liberada; a selecao nao pode mudar.' }); }
    const ids = Array.isArray(req.body.matricula_ids) ? req.body.matricula_ids.map(Number).filter(Boolean) : [];
    const val = await pool.query(
      `SELECT m.id AS matricula_id, m.aluno_id FROM matriculas m WHERE m.turma_id = $1 AND m.status='ativa' AND m.id = ANY($2::int[])`, [turma, ids]);
    await client.query('BEGIN');
    await client.query('DELETE FROM prova_alunos WHERE prova_id = $1', [req.params.id]);
    for (const row of val.rows) {
      await client.query(
        `INSERT INTO prova_alunos (prova_id, matricula_id, aluno_id) VALUES ($1,$2,$3)
         ON CONFLICT (prova_id, matricula_id) DO NOTHING`, [req.params.id, row.matricula_id, row.aluno_id]);
    }
    await client.query('COMMIT');
    res.json({ ok: true, selecionados: val.rows.length });
  } catch(e){ await client.query('ROLLBACK').catch(()=>{}); console.error('Erro selecionar alunos:', e); res.status(500).json({ erro: 'Erro ao selecionar os alunos.' }); }
  finally { client.release(); }
});

app.post('/professor/provas-recuperacao/:id/liberar', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) { return res.status(404).json({ erro: 'Prova nao encontrada.' }); }
    if (!await podeTurma(req, turma)) { return res.status(403).json({ erro: 'Sem acesso a esta prova.' }); }
    const p = (await pool.query('SELECT * FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (p.status !== 'rascunho') { return res.status(400).json({ erro: 'A prova ja foi liberada.' }); }
    const qn = (await pool.query('SELECT COUNT(*)::int c, COALESCE(SUM(pontos),0) s FROM prova_questoes WHERE prova_id=$1',[req.params.id])).rows[0];
    if (qn.c < 1) { return res.status(400).json({ erro: 'Inclua as questoes antes de liberar.' }); }
    if (Math.abs(Number(qn.s) - Number(p.nota_maxima)) > 0.001) { return res.status(400).json({ erro: 'A soma das pontuacoes deve ser ' + Number(p.nota_maxima) + '.' }); }
    const an = (await pool.query('SELECT COUNT(*)::int c FROM prova_alunos WHERE prova_id=$1',[req.params.id])).rows[0];
    if (an.c < 1) { return res.status(400).json({ erro: 'Selecione ao menos um aluno.' }); }
    const qlist = (await pool.query('SELECT ordem, tipo, enunciado, pontos, opcoes, gabarito FROM prova_questoes WHERE prova_id=$1 ORDER BY ordem',[req.params.id])).rows;
    for (const q of qlist) {
      if (!(q.enunciado||'').trim()) { return res.status(400).json({ erro: 'Questao ' + q.ordem + ': informe o enunciado.' }); }
      if (!(Number(q.pontos) > 0)) { return res.status(400).json({ erro: 'Questao ' + q.ordem + ': pontuacao invalida.' }); }
      if (q.tipo === 'multipla') {
        const ops = Array.isArray(q.opcoes) ? q.opcoes : [];
        if (ops.length < 2) { return res.status(400).json({ erro: 'Questao ' + q.ordem + ': multipla precisa de ao menos 2 opcoes.' }); }
        if (ops.some(o => !(o && (o.texto||'').trim()))) { return res.status(400).json({ erro: 'Questao ' + q.ordem + ': preencha todas as opcoes.' }); }
        if (!(Number.isInteger(q.gabarito) && q.gabarito >= 0 && q.gabarito < ops.length)) { return res.status(400).json({ erro: 'Questao ' + q.ordem + ': marque a opcao correta.' }); }
      }
    }
    await client.query('BEGIN');
    let avId = p.avaliacao_id;
    if (!avId) {
      let peso = 1;
      if (p.substitui_avaliacao_id) { const pv = await client.query('SELECT peso FROM avaliacoes WHERE id=$1',[p.substitui_avaliacao_id]); if (pv.rows.length) peso = Number(pv.rows[0].peso)||1; }
      const ins = await client.query(
        `INSERT INTO avaliacoes (turma_id, nome, peso, data, bimestre, substitui_avaliacao_id)
         VALUES ($1,$2,$3,CURRENT_DATE,$4,$5) RETURNING id`,
        [turma, p.titulo, peso, p.bimestre, p.substitui_avaliacao_id]);
      avId = ins.rows[0].id;
    }
    await client.query(`UPDATE provas_recuperacao SET status='liberada', avaliacao_id=$2, liberada_em=NOW() WHERE id=$1`, [req.params.id, avId]);
    await client.query('COMMIT');
    res.json({ ok: true, avaliacao_id: avId });
  } catch(e){ await client.query('ROLLBACK').catch(()=>{}); console.error('Erro liberar prova:', e); res.status(500).json({ erro: 'Erro ao liberar a prova.' }); }
  finally { client.release(); }
});

app.get('/professor/provas-recuperacao/:id/respostas', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) return res.status(404).json({ erro: 'Prova nao encontrada.' });
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso a esta prova.' });
    const alunos = (await pool.query(
      `SELECT pa.aluno_id, pa.matricula_id, pa.status, pa.nota_final, a.nome, a.codigo
       FROM prova_alunos pa JOIN alunos a ON a.id = pa.aluno_id WHERE pa.prova_id=$1 ORDER BY a.nome`, [req.params.id])).rows;
    const respostas = (await pool.query(
      `SELECT id, questao_id, aluno_id, resposta_texto, opcao_escolhida, (audio_base64 IS NOT NULL) AS tem_audio, pontos_obtidos, corrigida
       FROM prova_respostas WHERE prova_id=$1`, [req.params.id])).rows;
    const questoes = (await pool.query('SELECT id, ordem, tipo, enunciado, pontos, opcoes, gabarito FROM prova_questoes WHERE prova_id=$1 ORDER BY ordem',[req.params.id])).rows;
    res.json({ alunos, questoes, respostas });
  } catch(e){ console.error('Erro respostas prova:', e); res.status(500).json({ erro: 'Erro ao carregar respostas.' }); }
});

app.get('/professor/prova-respostas/:rid/audio', autenticar, somenteProfessor, async (req, res) => {
  try {
    const r = (await pool.query('SELECT audio_base64, audio_mime, prova_id FROM prova_respostas WHERE id=$1',[req.params.rid])).rows[0];
    if (!r || !r.audio_base64) return res.status(404).json({ erro: 'Sem audio.' });
    const turma = await turmaDaProva(r.prova_id);
    if (!await podeTurma(req, turma)) return res.status(403).json({ erro: 'Sem acesso.' });
    res.json({ audio_base64: r.audio_base64, audio_mime: r.audio_mime || 'audio/webm' });
  } catch(e){ console.error('Erro audio resposta:', e); res.status(500).json({ erro: 'Erro ao carregar o audio.' }); }
});

app.post('/professor/provas-recuperacao/:id/corrigir', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const turma = await turmaDaProva(req.params.id);
    if (turma == null) { return res.status(404).json({ erro: 'Prova nao encontrada.' }); }
    if (!await podeTurma(req, turma)) { return res.status(403).json({ erro: 'Sem acesso a esta prova.' }); }
    const p = (await pool.query('SELECT * FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (p.status === 'rascunho' || !p.avaliacao_id) { return res.status(400).json({ erro: 'Libere a prova antes de corrigir.' }); }
    const alunoId = Number(req.body.aluno_id);
    const pa = (await pool.query('SELECT * FROM prova_alunos WHERE prova_id=$1 AND aluno_id=$2',[req.params.id, alunoId])).rows[0];
    if (!pa) { return res.status(404).json({ erro: 'Aluno nao esta nesta prova.' }); }
    if (pa.status === 'pendente') { return res.status(400).json({ erro: 'O aluno ainda nao respondeu.' }); }
    const pontosMap = (req.body.pontos && typeof req.body.pontos === 'object') ? req.body.pontos : {};
    const questoes = (await pool.query('SELECT id, pontos FROM prova_questoes WHERE prova_id=$1',[req.params.id])).rows;
    const maxById = {}; questoes.forEach(q => maxById[q.id] = Number(q.pontos));
    await client.query('BEGIN');
    for (const qid of Object.keys(pontosMap)) {
      if (!(qid in maxById)) continue;
      let pts = Number(pontosMap[qid]); if (!(pts >= 0)) pts = 0; if (pts > maxById[qid]) pts = maxById[qid];
      await client.query('UPDATE prova_respostas SET pontos_obtidos=$1, corrigida=TRUE WHERE prova_id=$2 AND questao_id=$3 AND aluno_id=$4',[pts, req.params.id, qid, alunoId]);
    }
    const sumr = (await client.query('SELECT COALESCE(SUM(pontos_obtidos),0) s FROM prova_respostas WHERE prova_id=$1 AND aluno_id=$2',[req.params.id, alunoId])).rows[0];
    const nota = Math.min(Number(p.nota_maxima), Number(sumr.s));
    await client.query(`UPDATE prova_alunos SET status='corrigida', nota_final=$1, corrigida_em=NOW() WHERE prova_id=$2 AND aluno_id=$3`,[nota, req.params.id, alunoId]);
    await client.query(
      `INSERT INTO notas (avaliacao_id, matricula_id, nota, manual, lancada_por, lancada_em)
       VALUES ($1,$2,$3,TRUE,$4,NOW())
       ON CONFLICT (avaliacao_id, matricula_id) DO UPDATE SET nota=EXCLUDED.nota, manual=TRUE, lancada_por=EXCLUDED.lancada_por, lancada_em=NOW()`,
      [p.avaliacao_id, pa.matricula_id, nota, req.usuario.id || null]);
    await client.query('COMMIT');
    res.json({ ok: true, nota_final: nota });
  } catch(e){ await client.query('ROLLBACK').catch(()=>{}); console.error('Erro corrigir prova:', e); res.status(500).json({ erro: 'Erro ao corrigir.' }); }
  finally { client.release(); }
});

// ---------- Portal dos Pais ----------
app.get('/publico/portal/aluno/:id/provas-recuperacao', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const r = await pool.query(
      `SELECT p.id, p.titulo, p.status AS prova_status, pa.status AS aluno_status, pa.nota_final, p.nota_maxima
       FROM prova_alunos pa JOIN provas_recuperacao p ON p.id = pa.prova_id
       WHERE pa.aluno_id = $1 AND p.status IN ('liberada','encerrada') ORDER BY p.criado_em DESC`, [alunoId]);
    res.json(r.rows);
  } catch(e){ console.error('Erro provas aluno:', e); res.status(500).json({ erro: 'Erro ao carregar as provas.' }); }
});

app.get('/publico/portal/provas-recuperacao/:id', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.query.aluno_id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado.' });
    const pa = (await pool.query('SELECT status FROM prova_alunos WHERE prova_id=$1 AND aluno_id=$2',[req.params.id, alunoId])).rows[0];
    if (!pa) return res.status(403).json({ erro: 'Esta prova nao foi liberada para voce.' });
    const p = (await pool.query('SELECT id, titulo, status, nota_maxima FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!p || p.status === 'rascunho') return res.status(404).json({ erro: 'Prova indisponivel.' });
    const questoes = (await pool.query('SELECT id, ordem, tipo, enunciado, pontos, opcoes FROM prova_questoes WHERE prova_id=$1 ORDER BY ordem',[req.params.id])).rows;
    res.json({ prova: p, aluno_status: pa.status, questoes });
  } catch(e){ console.error('Erro abrir prova aluno:', e); res.status(500).json({ erro: 'Erro ao abrir a prova.' }); }
});

app.post('/publico/portal/provas-recuperacao/:id/responder', autenticarResponsavel, async (req, res) => {
  const client = await pool.connect();
  try {
    const alunoId = Number(req.body.aluno_id);
    if (!await vinculoOk(req.responsavelId, alunoId)) { return res.status(403).json({ erro: 'Acesso negado.' }); }
    const p = (await pool.query('SELECT id, status, nota_maxima FROM provas_recuperacao WHERE id=$1',[req.params.id])).rows[0];
    if (!p || p.status !== 'liberada') { return res.status(400).json({ erro: 'Prova nao esta disponivel para resposta.' }); }
    const pa = (await pool.query('SELECT status FROM prova_alunos WHERE prova_id=$1 AND aluno_id=$2',[req.params.id, alunoId])).rows[0];
    if (!pa) { return res.status(403).json({ erro: 'Esta prova nao foi liberada para voce.' }); }
    if (pa.status !== 'pendente') { return res.status(400).json({ erro: 'Voce ja respondeu a esta prova.' }); }
    const questoes = (await pool.query('SELECT id, tipo, pontos, gabarito FROM prova_questoes WHERE prova_id=$1',[req.params.id])).rows;
    const qById = {}; questoes.forEach(q => qById[q.id] = q);
    const respostas = Array.isArray(req.body.respostas) ? req.body.respostas : [];
    await client.query('BEGIN');
    for (const rsp of respostas) {
      const q = qById[Number(rsp.questao_id)]; if (!q) continue;
      let texto = null, opc = null, aud = null, amime = null, pontos = null, corr = false;
      if (q.tipo === 'multipla') {
        opc = Number.isInteger(rsp.opcao_escolhida) ? rsp.opcao_escolhida : null;
        pontos = (opc != null && opc === q.gabarito) ? Number(q.pontos) : 0; corr = true;
      } else if (q.tipo === 'descritiva') {
        texto = (rsp.resposta_texto || '').toString().slice(0, 8000);
      } else if (q.tipo === 'audio') {
        aud = (rsp.audio_base64 || '').toString();
        amime = (rsp.audio_mime || 'audio/webm').toString();
        if (aud) { if (aud.length > PROVA_AUDIO_MAX) { await client.query('ROLLBACK'); return res.status(413).json({ erro: 'Audio muito longo. Grave uma resposta mais curta.' }); } if (!PROVA_MIMES_AUDIO[amime]) amime = 'audio/webm'; }
        else aud = null;
      }
      await client.query(
        `INSERT INTO prova_respostas (prova_id, questao_id, aluno_id, resposta_texto, opcao_escolhida, audio_base64, audio_mime, pontos_obtidos, corrigida)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (questao_id, aluno_id) DO UPDATE SET resposta_texto=EXCLUDED.resposta_texto, opcao_escolhida=EXCLUDED.opcao_escolhida, audio_base64=COALESCE(EXCLUDED.audio_base64, prova_respostas.audio_base64), audio_mime=EXCLUDED.audio_mime, pontos_obtidos=EXCLUDED.pontos_obtidos, corrigida=EXCLUDED.corrigida`,
        [req.params.id, q.id, alunoId, texto, opc, aud, amime, pontos, corr]);
    }
    await client.query(`UPDATE prova_alunos SET status='respondida', respondida_em=NOW() WHERE prova_id=$1 AND aluno_id=$2`, [req.params.id, alunoId]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch(e){ await client.query('ROLLBACK').catch(()=>{}); console.error('Erro responder prova:', e); res.status(500).json({ erro: 'Erro ao enviar as respostas.' }); }
  finally { client.release(); }
});

app.get('/professor/turmas/:id/english-conclusao', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `WITH conclu AS (
         SELECT aluno_id FROM english_platform_progresso
          WHERE concluida = TRUE AND estacao IN ('listening','pron','speaking','vocab','check')
          GROUP BY aluno_id, modulo_key, atividade_idx
         HAVING COUNT(DISTINCT estacao) = 5
       )
       SELECT a.nome, a.codigo, (a.id IN (SELECT aluno_id FROM conclu)) AS concluida,
              (a.id IN (SELECT aluno_id FROM sva_conclusoes)) AS sva
         FROM alunos a
         JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa' AND m.turma_id = $1
        ORDER BY a.nome`, [req.params.id]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro conclusão EP (prof):', e); res.status(500).json({ erro: 'Erro ao montar o relatório de conclusão.' }); }
});
app.get('/professor/turmas/:id/english-atividades', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const dados = await dadosAtividadesEP(Number(req.params.id));
    if (!dados) return res.status(404).json({ erro: 'Turma não encontrada.' });
    res.json(dados);
  } catch (e) { console.error('Erro atividades EP (prof):', e); res.status(500).json({ erro: 'Erro ao montar o relatório de atividades.' }); }
});

// professor -> só as próprias turmas; gestão -> acesso amplo (null)
function escopoProfessor(req) {
  if (req.usuario.perfil === 'professor') return Number(req.usuario.referencia_id) || -1;
  return null;
}
async function podeTurma(req, turmaId) {
  const prof = escopoProfessor(req);
  if (prof === null) return true;
  const r = await pool.query(`SELECT 1 FROM turmas WHERE id = $1 AND professor_id = $2`, [turmaId, prof]);
  return r.rows.length > 0;
}
async function turmaDaAula(aulaId) {
  const r = await pool.query(`SELECT turma_id FROM aulas WHERE id = $1`, [aulaId]);
  return r.rows.length ? r.rows[0].turma_id : null;
}
async function turmaDaAvaliacao(avId) {
  const r = await pool.query(`SELECT turma_id FROM avaliacoes WHERE id = $1`, [avId]);
  return r.rows.length ? r.rows[0].turma_id : null;
}
const MIMES_OK = {
  'image/jpeg': 1, 'image/png': 1, 'image/webp': 1, 'image/gif': 1, 'application/pdf': 1,
  'application/msword': 1,
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 1,
  'audio/webm': 1, 'audio/mpeg': 1, 'audio/mp4': 1, 'audio/ogg': 1, 'audio/wav': 1, 'audio/x-m4a': 1, 'audio/aac': 1, 'audio/3gpp': 1
};
const LIMITE_ARQUIVO = 5 * 1024 * 1024;

// --- Turmas do professor ---
// ============================================================
// Acompanhamento pedagógico (v3.51) — leitura só para gestão/master monitorar a rotina
// dos professores (conteúdos lançados e chamada) SEM precisar entrar como professor.
// ============================================================
app.get('/admin/acompanhamento-pedagogico', autenticar, somenteGestao, async (req, res) => {
  try {
    const params = [];
    const cond = ["t.status <> 'encerrada'"];
    if (req.query.semestre) { params.push(String(req.query.semestre)); cond.push(`t.semestre = $${params.length}`); }
    if (req.query.turno)    { params.push(String(req.query.turno));    cond.push(`t.turno = $${params.length}`); }
    const where = 'WHERE ' + cond.join(' AND ');
    const r = await pool.query(
      `SELECT t.id AS turma_id, t.nome AS turma_nome, t.turno, t.semestre, t.status,
              COALESCE(p.nome, '— sem professor') AS professor_nome,
              (SELECT COUNT(*) FROM matriculas m WHERE m.turma_id = t.id AND m.status = 'ativa') AS alunos_ativos,
              (SELECT COUNT(*) FROM aulas a WHERE a.turma_id = t.id) AS total_aulas,
              (SELECT MAX(a.data) FROM aulas a WHERE a.turma_id = t.id) AS ultima_aula,
              (SELECT COUNT(*) FROM aulas a WHERE a.turma_id = t.id AND (a.conteudo IS NULL OR btrim(a.conteudo) = '')) AS aulas_sem_conteudo,
              (SELECT COUNT(*) FROM aulas a WHERE a.turma_id = t.id AND NOT EXISTS (SELECT 1 FROM frequencias f WHERE f.aula_id = a.id)) AS aulas_sem_chamada,
              (SELECT MAX(a.data) FROM aulas a WHERE a.turma_id = t.id AND EXISTS (SELECT 1 FROM frequencias f WHERE f.aula_id = a.id)) AS ultima_chamada,
              (SELECT COUNT(*) FROM avaliacoes av WHERE av.turma_id = t.id) AS total_avaliacoes,
              (SELECT COUNT(*) FROM atividades atv WHERE atv.turma_id = t.id) AS total_atividades,
              (SELECT COUNT(*) FROM ocorrencias oc WHERE oc.turma_id = t.id) AS total_ocorrencias
         FROM turmas t
         LEFT JOIN professores p ON p.id = t.professor_id
         ${where}
        ORDER BY COALESCE(p.nome, 'zzzz'), t.nome`, params);
    res.json({ turmas: r.rows });
  } catch (e) { console.error('Erro acompanhamento:', e); res.status(500).json({ erro: 'Erro ao carregar o acompanhamento pedagógico.' }); }
});

app.post('/professor/turmas/:id/english-visto', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const prof = req.usuario.referencia_id;
    if (!prof) return res.status(400).json({ erro: 'Apenas professores registram o visto da English Platform.' });
    await pool.query(
      `INSERT INTO english_platform_vistos (professor_id, turma_id, data) VALUES ($1,$2,CURRENT_DATE)
       ON CONFLICT (professor_id, turma_id, data) DO NOTHING`, [prof, req.params.id]);
    res.json({ ok: true, data: new Date().toLocaleDateString('en-CA', { timeZone: 'America/Fortaleza' }) });
  } catch (e) { console.error('Erro visto EP:', e); res.status(500).json({ erro: 'Erro ao registrar o visto.' }); }
});

// Relatório de DESEMPENHO por professor (uso do Portal, por semana letiva, em %). Só Gestão.
// v2: completude do conteúdo, pontualidade (chamada/conteúdo, daqui pra frente), responsividade a
// circulares (latência de leitura), tendência semanal e percentil frente à equipe.
app.get('/admin/relatorios/desempenho-professores', autenticar, somenteGestao, async (req, res) => {
  try {
    const semestre = req.query.semestre ? String(req.query.semestre) : await getConfig('semestre_vigente', '2026.2');
    const turno = req.query.turno ? String(req.query.turno) : null;
    const N = (await pool.query(
      `SELECT COUNT(*)::int c FROM calendario WHERE semestre=$1 AND titulo ILIKE 'Aula%' AND data<=CURRENT_DATE`, [semestre])).rows[0].c;
    const profs = (await pool.query(
      `SELECT p.id, p.nome AS professor_nome, u.id AS usuario_id
         FROM professores p LEFT JOIN usuarios u ON u.referencia_id=p.id AND u.perfil='professor'
        WHERE p.status='ativo' ORDER BY p.nome`)).rows;
    const turmas = (await pool.query(
      `SELECT t.id AS turma_id, t.professor_id,
         (SELECT COUNT(*)::int FROM aulas a WHERE a.turma_id=t.id AND a.data<=CURRENT_DATE AND a.conteudo IS NOT NULL AND btrim(a.conteudo)<>'') AS conteudo,
         (SELECT COUNT(*)::int FROM aulas a WHERE a.turma_id=t.id AND a.data<=CURRENT_DATE AND EXISTS(SELECT 1 FROM frequencias f WHERE f.aula_id=a.id)) AS chamada,
         (SELECT AVG((CASE WHEN a.objetivo IS NOT NULL AND btrim(a.objetivo)<>'' THEN 1 ELSE 0 END
                    + CASE WHEN a.metodologia IS NOT NULL AND btrim(a.metodologia)<>'' THEN 1 ELSE 0 END
                    + CASE WHEN a.avaliacao IS NOT NULL AND btrim(a.avaliacao)<>'' THEN 1 ELSE 0 END
                    + CASE WHEN a.habilidades IS NOT NULL AND array_length(a.habilidades,1)>0 THEN 1 ELSE 0 END)::numeric/4)
            FROM aulas a WHERE a.turma_id=t.id AND a.data<=CURRENT_DATE AND a.conteudo IS NOT NULL AND btrim(a.conteudo)<>'') AS completude,
         (SELECT AVG(CASE WHEN a.criado_em IS NULL THEN NULL
                     WHEN (a.criado_em::date - a.data) <= 2 THEN 1.0 WHEN (a.criado_em::date - a.data) <= 7 THEN 0.6 ELSE 0.3 END)
            FROM aulas a WHERE a.turma_id=t.id AND a.data<=CURRENT_DATE AND a.conteudo IS NOT NULL AND btrim(a.conteudo)<>'') AS pont_conteudo,
         (SELECT AVG(CASE WHEN fc.ch IS NULL THEN NULL
                     WHEN (fc.ch::date - a.data) <= 2 THEN 1.0 WHEN (fc.ch::date - a.data) <= 7 THEN 0.6 ELSE 0.3 END)
            FROM aulas a LEFT JOIN LATERAL (SELECT MIN(f.criado_em) ch FROM frequencias f WHERE f.aula_id=a.id) fc ON TRUE
           WHERE a.turma_id=t.id AND a.data<=CURRENT_DATE AND EXISTS(SELECT 1 FROM frequencias f WHERE f.aula_id=a.id)) AS pont_chamada,
         (SELECT COUNT(DISTINCT date_trunc('week', atv.criado_em))::int FROM atividades atv WHERE atv.turma_id=t.id) AS ativ_sem,
         (SELECT COUNT(DISTINCT date_trunc('week', av.criado_em))::int FROM avisos av WHERE av.turma_id=t.id) AS avisos_sem,
         (SELECT COUNT(DISTINCT date_trunc('week', ev.data::timestamp))::int FROM english_platform_vistos ev WHERE ev.turma_id=t.id) AS ep_sem,
         (SELECT COUNT(*)::int FROM avaliacoes a2 WHERE a2.turma_id=t.id) AS av_total,
         (SELECT COUNT(*)::int FROM avaliacoes a2 WHERE a2.turma_id=t.id
            AND (SELECT COUNT(*) FROM notas n WHERE n.avaliacao_id=a2.id) >= GREATEST((SELECT COUNT(*) FROM matriculas m WHERE m.turma_id=t.id AND m.status='ativa'),1)) AS av_completas
         FROM turmas t
        WHERE t.status<>'encerrada' AND t.professor_id IS NOT NULL
          AND ($1::text IS NULL OR t.semestre=$1) AND ($2::text IS NULL OR t.turno=$2)`, [semestre, turno])).rows;

    const porProf = {};
    for (const t of turmas) {
      const g = porProf[t.professor_id] || (porProf[t.professor_id] = { turmas:0, conteudo:0, chamada:0, ativ:0, avisos:0, ep:0, av_total:0, av_completas:0, comp:[], pc:[], pch:[] });
      g.turmas++;
      const cap = x => Math.min(Number(x||0), N);
      g.conteudo += cap(t.conteudo); g.chamada += cap(t.chamada);
      g.ativ += cap(t.ativ_sem); g.avisos += cap(t.avisos_sem); g.ep += cap(t.ep_sem);
      g.av_total += Number(t.av_total||0); g.av_completas += Number(t.av_completas||0);
      if (t.completude != null) g.comp.push(Number(t.completude));
      if (t.pont_conteudo != null) g.pc.push(Number(t.pont_conteudo));
      if (t.pont_chamada != null) g.pch.push(Number(t.pont_chamada));
    }
    const media = arr => arr.length ? arr.reduce((a,b)=>a+b,0)/arr.length : null;
    const pct = (num, den) => den > 0 ? (num/den) : null;

    // responsividade (latência de leitura das circulares) e tendência semanal — por professor
    for (const p of profs) {
      // responsividade
      let resp = null;
      if (p.usuario_id) {
        const circ = (await pool.query(
          `SELECT c.criada_em, cl.lida_em FROM circulares c
             LEFT JOIN circular_leituras cl ON cl.circular_id=c.id AND cl.usuario_id=$1
            WHERE c.publicada=TRUE AND c.destino IN ('professores','todos')`, [p.usuario_id])).rows;
        if (circ.length) {
          const scores = circ.map(c => {
            if (!c.lida_em) return 0;
            const hrs = (new Date(c.lida_em) - new Date(c.criada_em)) / 3600000;
            return hrs <= 48 ? 100 : (hrs <= 168 ? 70 : 40);
          });
          resp = Math.round(scores.reduce((a,b)=>a+b,0)/scores.length);
        }
      }
      p._resp = resp;
      // tendência semanal (conteúdo + chamada) nas semanas letivas
      const wk = (await pool.query(
        `SELECT date_trunc('week', a.data) AS w,
                BOOL_OR(a.conteudo IS NOT NULL AND btrim(a.conteudo)<>'') AS cont,
                BOOL_OR(EXISTS(SELECT 1 FROM frequencias f WHERE f.aula_id=a.id)) AS cham
           FROM aulas a JOIN turmas t ON t.id=a.turma_id
          WHERE t.professor_id=$1 AND a.data<=CURRENT_DATE AND t.status<>'encerrada'
            AND ($2::text IS NULL OR t.semestre=$2) AND ($3::text IS NULL OR t.turno=$3)
          GROUP BY w ORDER BY w`, [p.id, semestre, turno])).rows;
      p._tend = wk.map(r => Math.round(((r.cont?0.5:0)+(r.cham?0.5:0))*100));
    }

    const professores = profs.map(p => {
      const g = porProf[p.id] || { turmas:0 };
      const base = N * (g.turmas||0);
      const freqCont = base>0 ? pct(g.conteudo, base) : null;
      const freqCham = base>0 ? pct(g.chamada, base) : null;
      const comp = media(g.comp||[]);            // 0..1 completude média
      const pc = media(g.pc||[]);                // 0..1 pontualidade conteúdo (null se sem carimbo)
      const pch = media(g.pch||[]);              // 0..1 pontualidade chamada
      const fComp = comp==null ? 1 : (0.8 + 0.2*comp);
      const fPc = pc==null ? 1 : (0.8 + 0.2*pc);
      const fPch = pch==null ? 1 : (0.8 + 0.2*pch);
      const dim = {
        conteudo: freqCont==null ? null : Math.round(freqCont * fComp * fPc * 100),
        chamada: freqCham==null ? null : Math.round(freqCham * fPch * 100),
        atividades: base>0 ? Math.round(pct(g.ativ, base)*100) : null,
        avisos: base>0 ? Math.round(pct(g.avisos, base)*100) : null,
        responsividade: p._resp,
        notas: (g.av_total||0)>0 ? Math.round(pct(g.av_completas, g.av_total)*100) : null
      };
      const vals = Object.values(dim).filter(v => v != null);
      const final = vals.length ? Math.round(vals.reduce((a,b)=>a+b,0)/vals.length) : null;
      return { professor_id:p.id, professor_nome:p.professor_nome, turmas:g.turmas||0, dimensoes:dim, final,
               completude: comp==null?null:Math.round(comp*100), tendencia:p._tend||[] };
    }).filter(p => p.turmas > 0);

    // percentil frente à equipe (sobre a nota final)
    const finais = professores.filter(p=>p.final!=null).map(p=>p.final).sort((a,b)=>a-b);
    professores.forEach(p => {
      if (p.final==null || finais.length<2) { p.percentil = null; return; }
      const abaixo = finais.filter(v => v < p.final).length;
      p.percentil = Math.round((abaixo/(finais.length-1))*100);
    });
    professores.sort((a,b)=> (b.final??-1)-(a.final??-1));

    res.json({ semestre, semanas_letivas:N, professores, filtros:{semestre,turno} });
  } catch (e) { console.error('Erro desempenho professores:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório de desempenho.' }); }
});

app.get('/admin/relatorios/uso-professores', autenticar, somenteGestao, async (req, res) => {
  try {
    const semestre = req.query.semestre ? String(req.query.semestre) : null;
    const turno = req.query.turno ? String(req.query.turno) : null;
    const dias = Math.max(1, Number(req.query.dias) || 14);
    const tf = "t.status <> 'encerrada' AND ($1::text IS NULL OR t.semestre = $1) AND ($2::text IS NULL OR t.turno = $2)";
    const r = await pool.query(
      `SELECT p.id, p.nome AS professor_nome, p.status,
        (SELECT COUNT(*) FROM turmas t WHERE t.professor_id=p.id AND ${tf}) AS turmas,
        (SELECT COUNT(*) FROM matriculas m JOIN turmas t ON t.id=m.turma_id WHERE t.professor_id=p.id AND m.status='ativa' AND ${tf}) AS alunos,
        (SELECT COUNT(*) FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE t.professor_id=p.id AND ${tf}) AS aulas,
        (SELECT MAX(a.data) FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE t.professor_id=p.id AND ${tf}) AS ultima_aula,
        (SELECT COUNT(*) FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE t.professor_id=p.id AND ${tf} AND (a.conteudo IS NULL OR btrim(a.conteudo)='')) AS aulas_sem_conteudo,
        (SELECT COUNT(*) FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE t.professor_id=p.id AND ${tf} AND NOT EXISTS (SELECT 1 FROM frequencias f WHERE f.aula_id=a.id)) AS aulas_sem_chamada,
        (SELECT MAX(a.data) FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE t.professor_id=p.id AND ${tf} AND EXISTS (SELECT 1 FROM frequencias f WHERE f.aula_id=a.id)) AS ultima_chamada,
        (SELECT COUNT(*) FROM avaliacoes av JOIN turmas t ON t.id=av.turma_id WHERE t.professor_id=p.id AND ${tf}) AS avaliacoes,
        (SELECT COUNT(*) FROM notas n JOIN avaliacoes av ON av.id=n.avaliacao_id JOIN turmas t ON t.id=av.turma_id WHERE t.professor_id=p.id AND ${tf}) AS notas,
        (SELECT MAX(n.lancada_em) FROM notas n JOIN avaliacoes av ON av.id=n.avaliacao_id JOIN turmas t ON t.id=av.turma_id WHERE t.professor_id=p.id AND ${tf}) AS ultima_nota,
        (SELECT COUNT(*) FROM atividades atv WHERE atv.professor_id=p.id) AS atividades,
        (SELECT MAX(atv.criado_em) FROM atividades atv WHERE atv.professor_id=p.id) AS ultima_atividade,
        (SELECT COUNT(*) FROM ocorrencias oc WHERE oc.professor_id=p.id) AS ocorrencias,
        (SELECT MAX(oc.criado_em) FROM ocorrencias oc WHERE oc.professor_id=p.id) AS ultima_ocorrencia
       FROM professores p WHERE p.status='ativo' ORDER BY p.nome`, [semestre, turno]);
    const agora = Date.now(); const limiteMs = dias*24*60*60*1000;
    const professores = r.rows.map(p => {
      const datas = [p.ultima_aula, p.ultima_chamada, p.ultima_nota, p.ultima_atividade, p.ultima_ocorrencia].filter(Boolean).map(d => new Date(d).getTime());
      const ultimoUso = datas.length ? new Date(Math.max(...datas)) : null;
      const totalInsercoes = Number(p.aulas)+Number(p.avaliacoes)+Number(p.notas)+Number(p.atividades)+Number(p.ocorrencias);
      let situacao; if (totalInsercoes===0) situacao='sem_uso'; else if (ultimoUso && (agora-ultimoUso.getTime())>limiteMs) situacao='atrasado'; else situacao='em_dia';
      return { professor_id:p.id, professor_nome:p.professor_nome, turmas:Number(p.turmas), alunos:Number(p.alunos), aulas:Number(p.aulas), ultima_aula:p.ultima_aula,
        aulas_sem_conteudo:Number(p.aulas_sem_conteudo), aulas_sem_chamada:Number(p.aulas_sem_chamada), ultima_chamada:p.ultima_chamada,
        avaliacoes:Number(p.avaliacoes), notas:Number(p.notas), ultima_nota:p.ultima_nota, atividades:Number(p.atividades), ocorrencias:Number(p.ocorrencias),
        ultimo_uso: ultimoUso?ultimoUso.toISOString():null, total_insercoes:totalInsercoes, situacao };
    });
    const geral = { professores:professores.length, em_dia:professores.filter(p=>p.situacao==='em_dia').length, atrasados:professores.filter(p=>p.situacao==='atrasado').length, sem_uso:professores.filter(p=>p.situacao==='sem_uso').length, dias };
    res.json({ professores, geral, filtros:{semestre,turno,dias} });
  } catch (e) { console.error('Erro relatorio uso professores:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório de uso dos professores.' }); }
});

app.get('/admin/acompanhamento-pedagogico/turma/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const th = await pool.query(
      `SELECT t.id, t.nome, t.turno, t.semestre, t.status, COALESCE(p.nome, '— sem professor') AS professor_nome,
              (SELECT COUNT(*) FROM matriculas m WHERE m.turma_id = t.id AND m.status = 'ativa') AS alunos_ativos
         FROM turmas t LEFT JOIN professores p ON p.id = t.professor_id WHERE t.id = $1`, [id]);
    if (!th.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const aulas = await pool.query(
      `SELECT a.id, a.data, a.conteudo,
              EXISTS (SELECT 1 FROM frequencias f WHERE f.aula_id = a.id) AS tem_chamada,
              (SELECT COUNT(*) FROM frequencias f WHERE f.aula_id = a.id AND f.presente = TRUE) AS presentes,
              (SELECT COUNT(*) FROM frequencias f WHERE f.aula_id = a.id AND f.presente = FALSE) AS faltas
         FROM aulas a WHERE a.turma_id = $1 ORDER BY a.data DESC, a.id DESC`, [id]);
    res.json({ turma: th.rows[0], aulas: aulas.rows });
  } catch (e) { console.error('Erro acompanhamento turma:', e); res.status(500).json({ erro: 'Erro ao carregar a turma.' }); }
});

// ============================================================
// Controle de Presença em Reunião de Pais/Responsáveis (v3.52)
// Gestão cadastra a reunião e marca a presença dos responsáveis; o pai vê no Portal.
// ============================================================
async function _semestreVigente() {
  try { const r = await pool.query(`SELECT valor FROM configuracoes WHERE chave = 'semestre_vigente'`); return r.rows.length ? JSON.parse(r.rows[0].valor) : ''; }
  catch (e) { return ''; }
}
const _totalResponsaveisElegiveis = async () => {
  const r = await pool.query(`SELECT COUNT(DISTINCT ar.responsavel_id) AS n FROM aluno_responsavel ar JOIN matriculas m ON m.aluno_id = ar.aluno_id AND m.status = 'ativa'`);
  return Number(r.rows[0].n) || 0;
};

app.get('/admin/reunioes', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT r.id, r.titulo, r.data, r.hora, r.semestre, r.descricao, r.turno,
              (SELECT COUNT(*) FROM reuniao_presencas rp WHERE rp.reuniao_id = r.id AND rp.presente = TRUE) AS presentes,
              (SELECT COUNT(*) FROM reuniao_presencas rp WHERE rp.reuniao_id = r.id AND rp.presente = FALSE) AS ausentes
         FROM reunioes_pais r ORDER BY r.data DESC, r.id DESC`);
    res.json({ reunioes: r.rows, total_responsaveis: await _totalResponsaveisElegiveis() });
  } catch (e) { console.error('Erro reunioes:', e); res.status(500).json({ erro: 'Erro ao listar as reuniões.' }); }
});

app.post('/admin/reunioes', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = String(req.body.titulo || '').trim();
    const data = String(req.body.data || '').trim();
    if (!titulo || !data) return res.status(400).json({ erro: 'Título e data são obrigatórios.' });
    const semestre = String(req.body.semestre || '').trim() || await _semestreVigente();
    const turno = ['manha','tarde','unificado'].includes(req.body.turno) ? req.body.turno : 'unificado';
    const r = await pool.query(
      `INSERT INTO reunioes_pais (titulo, data, hora, semestre, descricao, turno) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [titulo, data, String(req.body.hora || '').trim() || null, semestre || null, String(req.body.descricao || '').trim() || null, turno]);
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro criar reuniao:', e); res.status(500).json({ erro: 'Erro ao criar a reunião.' }); }
});

app.put('/admin/reunioes/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = String(req.body.titulo || '').trim();
    const data = String(req.body.data || '').trim();
    if (!titulo || !data) return res.status(400).json({ erro: 'Título e data são obrigatórios.' });
    const turno = ['manha','tarde','unificado'].includes(req.body.turno) ? req.body.turno : 'unificado';
    const r = await pool.query(
      `UPDATE reunioes_pais SET titulo=$1, data=$2, hora=$3, semestre=$4, descricao=$5, turno=$6 WHERE id=$7 RETURNING *`,
      [titulo, data, String(req.body.hora || '').trim() || null, String(req.body.semestre || '').trim() || null, String(req.body.descricao || '').trim() || null, turno, Number(req.params.id)]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Reunião não encontrada.' });
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro editar reuniao:', e); res.status(500).json({ erro: 'Erro ao editar a reunião.' }); }
});

app.delete('/admin/reunioes/:id', autenticar, somenteGestao, async (req, res) => {
  try { await pool.query(`DELETE FROM reunioes_pais WHERE id = $1`, [Number(req.params.id)]); res.json({ ok: true }); }
  catch (e) { console.error('Erro excluir reuniao:', e); res.status(500).json({ erro: 'Erro ao excluir a reunião.' }); }
});

// Tela de chamada: todos os responsáveis com aluno ativo + presença nesta reunião
app.get('/admin/reunioes/:id/presencas', autenticar, somenteGestao, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const rh = await pool.query(`SELECT id, titulo, data, hora, semestre, descricao, turno FROM reunioes_pais WHERE id = $1`, [id]);
    if (!rh.rows.length) return res.status(404).json({ erro: 'Reunião não encontrada.' });
    const turnoRe = rh.rows[0].turno;
    const condTurno = turnoRe === 'manha' ? " AND t.turno = 'Matutino'" : turnoRe === 'tarde' ? " AND t.turno = 'Vespertino'" : '';
    const busca = req.query.busca ? String(req.query.busca).trim() : '';
    const params = [id];
    let filtro = '';
    if (busca) { params.push('%' + busca + '%'); filtro = ` AND (r.nome ILIKE $${params.length} OR r.cpf ILIKE $${params.length})`; }
    const lista = await pool.query(
      `SELECT r.id AS responsavel_id, r.nome, r.cpf, r.whatsapp, rp.presente,
              (SELECT string_agg(DISTINCT a.nome, ', ') FROM aluno_responsavel ar
                 JOIN alunos a ON a.id = ar.aluno_id
                 JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
                WHERE ar.responsavel_id = r.id) AS filhos
         FROM responsaveis r
         LEFT JOIN reuniao_presencas rp ON rp.reuniao_id = $1 AND rp.responsavel_id = r.id
        WHERE EXISTS (SELECT 1 FROM aluno_responsavel ar JOIN matriculas m ON m.aluno_id = ar.aluno_id AND m.status = 'ativa' JOIN turmas t ON t.id = m.turma_id WHERE ar.responsavel_id = r.id${condTurno})${filtro}
        ORDER BY r.nome`, params);
    res.json({ reuniao: rh.rows[0], responsaveis: lista.rows });
  } catch (e) { console.error('Erro presencas reuniao:', e); res.status(500).json({ erro: 'Erro ao carregar a lista de presença.' }); }
});

// Marcar/alterar/limpar a presença de um responsável
app.post('/admin/reunioes/:id/presenca', autenticar, somenteGestao, async (req, res) => {
  try {
    const reuniaoId = Number(req.params.id);
    const respId = Number(req.body.responsavel_id);
    if (!respId) return res.status(400).json({ erro: 'Responsável inválido.' });
    if (req.body.presente === null) {
      await pool.query(`DELETE FROM reuniao_presencas WHERE reuniao_id = $1 AND responsavel_id = $2`, [reuniaoId, respId]);
      return res.json({ ok: true, presente: null });
    }
    const presente = !!req.body.presente;
    await pool.query(
      `INSERT INTO reuniao_presencas (reuniao_id, responsavel_id, presente, marcado_por)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT (reuniao_id, responsavel_id)
       DO UPDATE SET presente = EXCLUDED.presente, marcado_em = NOW(), marcado_por = EXCLUDED.marcado_por`,
      [reuniaoId, respId, presente, req.usuario.id]);
    res.json({ ok: true, presente });
  } catch (e) { console.error('Erro marcar presenca:', e); res.status(500).json({ erro: 'Erro ao registrar a presença.' }); }
});

// Portal do responsável: reuniões + a própria presença
app.get('/publico/portal/reunioes', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT r.id, r.titulo, r.data, r.hora, r.semestre, r.descricao, rp.presente
         FROM reunioes_pais r
         LEFT JOIN reuniao_presencas rp ON rp.reuniao_id = r.id AND rp.responsavel_id = $1
        ORDER BY r.data DESC, r.id DESC`, [req.responsavelId]);
    res.json(r.rows);
  } catch (e) { console.error('Erro portal reunioes:', e); res.status(500).json({ erro: 'Erro ao carregar as reuniões.' }); }
});

// ============================================================
// Não lidos (v3.53) — avisos/circulares/ocorrências novos sinalizados no Portal
// ============================================================
app.get('/publico/portal/nao-lidos', autenticarResponsavel, async (req, res) => {
  try {
    const q = await pool.query(
      `SELECT
        (SELECT COUNT(*) FROM avisos av
           WHERE av.escopo = 'geral'
             AND NOT EXISTS (SELECT 1 FROM leituras l WHERE l.perfil='responsavel' AND l.usuario_id=$1 AND l.tipo='aviso' AND l.item_id=av.id)) AS informativos,
        (SELECT COUNT(*) FROM avisos av
           WHERE ((av.escopo='turma' AND av.turma_id IN (SELECT m.turma_id FROM aluno_responsavel ar JOIN matriculas m ON m.aluno_id=ar.aluno_id AND m.status='ativa' WHERE ar.responsavel_id=$1))
               OR (av.escopo='aluno' AND av.aluno_id IN (SELECT ar.aluno_id FROM aluno_responsavel ar JOIN matriculas m ON m.aluno_id=ar.aluno_id AND m.status='ativa' WHERE ar.responsavel_id=$1)))
             AND NOT EXISTS (SELECT 1 FROM leituras l WHERE l.perfil='responsavel' AND l.usuario_id=$1 AND l.tipo='aviso' AND l.item_id=av.id)) AS avisos,
        (SELECT COUNT(*) FROM ocorrencias oc
           WHERE oc.visivel_responsavel = TRUE
             AND oc.aluno_id IN (SELECT ar.aluno_id FROM aluno_responsavel ar JOIN matriculas m ON m.aluno_id=ar.aluno_id AND m.status='ativa' WHERE ar.responsavel_id=$1)
             AND NOT EXISTS (SELECT 1 FROM leituras l WHERE l.perfil='responsavel' AND l.usuario_id=$1 AND l.tipo='ocorrencia' AND l.item_id=oc.id)) AS ocorrencias`,
      [req.responsavelId]);
    const row = q.rows[0] || {};
    res.json({ informativos: Number(row.informativos) || 0, avisos: Number(row.avisos) || 0, ocorrencias: Number(row.ocorrencias) || 0 });
  } catch (e) { console.error('Erro nao-lidos:', e); res.status(500).json({ erro: 'Erro ao verificar novidades.' }); }
});

app.post('/publico/portal/marcar-lido', autenticarResponsavel, async (req, res) => {
  try {
    const tipo = req.body.tipo;
    if (!['aviso', 'ocorrencia'].includes(tipo)) return res.status(400).json({ erro: 'Tipo inválido.' });
    const ids = Array.isArray(req.body.ids) ? req.body.ids.map(Number).filter(Boolean) : [];
    if (!ids.length) return res.json({ ok: true });
    await pool.query(
      `INSERT INTO leituras (perfil, usuario_id, tipo, item_id)
       SELECT 'responsavel', $1, $2, x FROM unnest($3::int[]) AS x
       ON CONFLICT (perfil, usuario_id, tipo, item_id) DO NOTHING`,
      [req.responsavelId, tipo, ids]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro marcar-lido:', e); res.status(500).json({ erro: 'Erro ao marcar como lido.' }); }
});

// Relatório: responsáveis que JÁ PAGARAM a English Platform (pago_em preenchido) (v3.54)
app.get('/admin/english-platform/relatorio-pagos', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const itens = await pool.query(
      `SELECT ep.aluno_id, ep.status, ep.pago_em, ep.pagamento_ref, ep.valor,
              a.nome AS aluno_nome, a.codigo AS aluno_codigo,
              t.nome AS turma_nome, t.turno,
              r.id AS responsavel_id, r.nome AS responsavel_nome, r.cpf AS responsavel_cpf, r.whatsapp AS responsavel_whatsapp
         FROM english_platform_acesso ep
         JOIN alunos a ON a.id = ep.aluno_id
         LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
         LEFT JOIN turmas t ON t.id = m.turma_id
         LEFT JOIN responsaveis r ON r.id = ep.solicitado_por
        WHERE ep.pago_em IS NOT NULL
        ORDER BY r.nome NULLS LAST, a.nome`);
    const resumo = await pool.query(
      `SELECT COUNT(DISTINCT ep.solicitado_por) AS pais, COUNT(*)::int AS alunos, COALESCE(SUM(ep.valor), 0) AS valor_total
         FROM english_platform_acesso ep WHERE ep.pago_em IS NOT NULL`);
    res.json({ itens: itens.rows, resumo: resumo.rows[0] });
  } catch (e) { console.error('Erro relatorio EP pagos:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório.' }); }
});

// Reconciliação retroativa: baixa a Taxa da Plataforma dos alunos cujo acesso EP já foi pago
// (pago_em preenchido) mas cuja conta a receber ainda está aberta — pagamentos anteriores à
// baixa automática (v3.55). Comando único acionado pelo master. (v3.56)
app.post('/admin/english-platform/reconciliar-taxas', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const _jan = janelaSemestre(await getConfig('semestre_vigente', '2026.2'));
    const r = await pool.query(
      `UPDATE contas_receber cr
          SET status = 'paga', data_pagamento = CURRENT_DATE, forma_pagamento = 'PIX',
              valor_recebido = cr.valor_final
        WHERE cr.status IN ('pendente','atrasada')
          AND cr.descricao ILIKE 'Taxa da Plataforma%'
          AND cr.vencimento BETWEEN $1 AND $2
          AND cr.aluno_id IN (SELECT ep.aluno_id FROM english_platform_acesso ep WHERE ep.pago_em IS NOT NULL)`,
      [_jan.ini, _jan.fim]);
    res.json({ ok: true, baixadas: r.rowCount });
  } catch (e) { console.error('Erro reconciliar taxas EP:', e); res.status(500).json({ erro: 'Erro ao reconciliar as taxas da plataforma.' }); }
});

// Portal do responsável: contagem de contas VENCIDAS (para alertar o pai ao acessar) (v3.57)
app.get('/publico/portal/vencidas', autenticarResponsavel, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT cr.aluno_id, a.nome, COUNT(*)::int AS qtd, COALESCE(SUM(cr.valor_final), 0) AS total
         FROM contas_receber cr
         JOIN alunos a ON a.id = cr.aluno_id
        WHERE (cr.status = 'atrasada' OR (cr.status = 'pendente' AND cr.vencimento < CURRENT_DATE))
          AND cr.aluno_id IN (SELECT ar.aluno_id FROM aluno_responsavel ar WHERE ar.responsavel_id = $1)
        GROUP BY cr.aluno_id, a.nome
        ORDER BY total DESC`,
      [req.responsavelId]);
    const alunosV = r.rows.map(x => ({ aluno_id: x.aluno_id, nome: x.nome, qtd: x.qtd, total: Number(x.total) }));
    const qtd = alunosV.reduce((s, x) => s + x.qtd, 0);
    const total = alunosV.reduce((s, x) => s + x.total, 0);
    res.json({ qtd, total, alunos: alunosV });
  } catch (e) { console.error('Erro portal vencidas:', e); res.status(500).json({ erro: 'Erro ao verificar pendências.' }); }
});

// ===================== Controle de Almoço =====================
// Gestão cadastra o cardápio por data; professores escolhem; relatório retorna as escolhas.
app.get('/admin/almoco/cardapios', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT c.*, (SELECT COUNT(*)::int FROM almoco_escolhas e WHERE e.cardapio_id = c.id) AS escolhas FROM almoco_cardapio c ORDER BY c.data DESC`);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro cardapios:', e); res.status(500).json({ erro: 'Erro ao listar cardápios.' }); }
});
app.get('/admin/almoco/cardapio/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT * FROM almoco_cardapio WHERE id = $1`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Cardápio não encontrado.' });
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro cardapio:', e); res.status(500).json({ erro: 'Erro ao buscar cardápio.' }); }
});
app.post('/admin/almoco/cardapio', autenticar, somenteGestao, async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.data) return res.status(400).json({ erro: 'Informe a data.' });
    const campos = ['proteina1','proteina2','proteina3','arroz1','arroz2','salada1','salada2','feijao1','feijao2','farofa1','farofa2','macarrao1','macarrao2'];
    const vals = campos.map(k => (b[k] != null ? String(b[k]).trim() : '') || null);
    const r = await pool.query(
      `INSERT INTO almoco_cardapio (data, proteina1,proteina2,proteina3, arroz1,arroz2, salada1,salada2, feijao1,feijao2, farofa1,farofa2, macarrao1,macarrao2)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       ON CONFLICT (data) DO UPDATE SET
         proteina1=EXCLUDED.proteina1, proteina2=EXCLUDED.proteina2, proteina3=EXCLUDED.proteina3,
         arroz1=EXCLUDED.arroz1, arroz2=EXCLUDED.arroz2, salada1=EXCLUDED.salada1, salada2=EXCLUDED.salada2,
         feijao1=EXCLUDED.feijao1, feijao2=EXCLUDED.feijao2, farofa1=EXCLUDED.farofa1, farofa2=EXCLUDED.farofa2,
         macarrao1=EXCLUDED.macarrao1, macarrao2=EXCLUDED.macarrao2
       RETURNING *`,
      [b.data, ...vals]);
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro salvar cardapio:', e); res.status(500).json({ erro: 'Erro ao salvar o cardápio.' }); }
});
app.delete('/admin/almoco/cardapio/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM almoco_cardapio WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Cardápio não encontrado.' });
    res.json({ mensagem: 'Cardápio excluído.' });
  } catch (e) { console.error('Erro excluir cardapio:', e); res.status(500).json({ erro: 'Erro ao excluir.' }); }
});
app.get('/admin/almoco/relatorio/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const c = await pool.query(`SELECT * FROM almoco_cardapio WHERE id = $1`, [req.params.id]);
    if (!c.rows.length) return res.status(404).json({ erro: 'Cardápio não encontrado.' });
    const e = await pool.query(
      `SELECT x.id, COALESCE(p.nome, x.nome_avulso) AS professor, x.funcao, p.codigo, x.proteina, x.arroz, x.salada, x.feijao, x.farofa, x.macarrao, x.atualizado_em, (x.professor_id IS NULL) AS avulso
         FROM almoco_escolhas x LEFT JOIN professores p ON p.id = x.professor_id
        WHERE x.cardapio_id = $1 ORDER BY COALESCE(p.nome, x.nome_avulso)`, [req.params.id]);
    const tot = await pool.query(`SELECT proteina, COUNT(*)::int AS n FROM almoco_escolhas WHERE cardapio_id = $1 AND proteina IS NOT NULL GROUP BY proteina ORDER BY n DESC`, [req.params.id]);
    res.json({ cardapio: c.rows[0], total: e.rows.length, itens: e.rows, totaisProteina: tot.rows });
  } catch (e) { console.error('Erro relatorio almoco:', e); res.status(500).json({ erro: 'Erro ao montar o relatório.' }); }
});
// Gestão: acrescentar escolha de funcionário SEM cadastro (porteiro, vigilante...).
app.post('/admin/almoco/escolha-avulsa', autenticar, somenteGestao, async (req, res) => {
  try {
    const b = req.body || {};
    const cardapioId = Number(b.cardapio_id);
    const nome = (b.nome_avulso != null ? String(b.nome_avulso).trim() : '');
    if (!cardapioId) return res.status(400).json({ erro: 'Cardápio inválido.' });
    if (!nome) return res.status(400).json({ erro: 'Informe o nome do funcionário.' });
    const c = await pool.query(`SELECT * FROM almoco_cardapio WHERE id = $1`, [cardapioId]);
    if (!c.rows.length) return res.status(404).json({ erro: 'Cardápio não encontrado.' });
    const card = c.rows[0];
    const norm = (x) => (x != null ? String(x).trim() : '') || null;
    const proteina = norm(b.proteina), arroz = norm(b.arroz), salada = norm(b.salada), feijao = norm(b.feijao), farofa = norm(b.farofa), macarrao = norm(b.macarrao);
    const oneOf = (val, opts) => { const o = opts.filter(Boolean); return val == null || o.length === 0 || o.includes(val); };
    if (!oneOf(proteina, [card.proteina1, card.proteina2, card.proteina3]) || !oneOf(arroz, [card.arroz1, card.arroz2]) || !oneOf(salada, [card.salada1, card.salada2]) || !oneOf(feijao, [card.feijao1, card.feijao2]) || !oneOf(farofa, [card.farofa1, card.farofa2]) || !oneOf(macarrao, [card.macarrao1, card.macarrao2])) {
      return res.status(400).json({ erro: 'Opção fora do cardápio.' });
    }
    const r = await pool.query(
      `INSERT INTO almoco_escolhas (cardapio_id, professor_id, nome_avulso, funcao, proteina, arroz, salada, feijao, farofa, macarrao, atualizado_em)
       VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8, $9, NOW()) RETURNING id`,
      [cardapioId, nome, norm(b.funcao), proteina, arroz, salada, feijao, farofa, macarrao]);
    res.json({ ok: true, id: r.rows[0].id });
  } catch (e) { console.error('Erro avulso almoco:', e); res.status(500).json({ erro: 'Erro ao adicionar funcionário.' }); }
});
// Gestão: remover uma escolha (avulsa ou de professor).
app.delete('/admin/almoco/escolha/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM almoco_escolhas WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Escolha não encontrada.' });
    res.json({ mensagem: 'Escolha removida.' });
  } catch (e) { console.error('Erro remover escolha:', e); res.status(500).json({ erro: 'Erro ao remover.' }); }
});
// Professor: ver cardápios (hoje em diante) com a própria escolha, e registrar a escolha.
// Professor: níveis (módulos) das próprias turmas — para experimentar na English Platform.
app.get('/professor/english-platform/dialogos', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `SELECT DISTINCT d.id, d.titulo, d.criado_em, a.nome AS aluno,
              COALESCE(jsonb_array_length(d.conteudo->'linhas'), 0) AS falas,
              ((d.conteudo ? 'trad') AND COALESCE(jsonb_array_length(d.conteudo->'trad'), 0) > 0) AS traduzido
         FROM english_dialogos d
         JOIN alunos a ON a.id = d.aluno_id
         JOIN matriculas m ON m.aluno_id = d.aluno_id
         JOIN turmas t ON t.id = m.turma_id
        WHERE t.professor_id = $1
        ORDER BY d.criado_em DESC LIMIT 200`, [prof]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro listar diálogos (prof):', e); res.status(500).json({ erro: 'Erro ao listar os diálogos.' }); }
});
app.get('/professor/english-platform/dialogos/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `SELECT d.id, d.titulo, d.conteudo, d.criado_em, a.nome AS aluno
         FROM english_dialogos d
         JOIN alunos a ON a.id = d.aluno_id
        WHERE d.id = $1
          AND EXISTS (SELECT 1 FROM matriculas m JOIN turmas t ON t.id = m.turma_id WHERE m.aluno_id = d.aluno_id AND t.professor_id = $2)`,
      [Number(req.params.id), prof]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Diálogo não encontrado.' });
    const row = r.rows[0]; const c = row.conteudo || {};
    res.json({ id: row.id, titulo: row.titulo, aluno: row.aluno, criado_em: row.criado_em, linhas: c.linhas || [], trad: c.trad || [] });
  } catch (e) { console.error('Erro abrir diálogo (prof):', e); res.status(500).json({ erro: 'Erro ao abrir o diálogo.' }); }
});
app.get('/professor/english-platform/meus-modulos', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `SELECT DISTINCT COALESCE(t.plataforma_modulo, n.plataforma_modulo) AS modulo_key, n.nome AS nivel
         FROM turmas t JOIN niveis n ON n.id = t.nivel_id
        WHERE t.professor_id = $1 AND COALESCE(t.plataforma_modulo, n.plataforma_modulo) IS NOT NULL
        ORDER BY n.nome`, [prof]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro meus-modulos:', e); res.status(500).json({ erro: 'Erro ao carregar seus níveis.' }); }
});
app.get('/professor/almoco/cardapios', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `SELECT c.*, x.proteina AS esc_proteina, x.arroz AS esc_arroz, x.salada AS esc_salada, x.feijao AS esc_feijao, x.farofa AS esc_farofa, x.macarrao AS esc_macarrao
         FROM almoco_cardapio c
         LEFT JOIN almoco_escolhas x ON x.cardapio_id = c.id AND x.professor_id = $1
        WHERE c.data >= CURRENT_DATE - INTERVAL '1 day'
        ORDER BY c.data ASC`, [prof]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro cardapios prof:', e); res.status(500).json({ erro: 'Erro ao carregar o cardápio.' }); }
});
app.post('/professor/almoco/escolha', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    if (!prof) return res.status(400).json({ erro: 'Apenas professores registram a escolha do almoço.' });
    const b = req.body || {};
    const cardapioId = Number(b.cardapio_id);
    if (!cardapioId) return res.status(400).json({ erro: 'Cardápio inválido.' });
    const c = await pool.query(`SELECT * FROM almoco_cardapio WHERE id = $1`, [cardapioId]);
    if (!c.rows.length) return res.status(404).json({ erro: 'Cardápio não encontrado.' });
    const card = c.rows[0];
    const norm = (x) => (x != null ? String(x).trim() : '') || null;
    const proteina = norm(b.proteina), arroz = norm(b.arroz), salada = norm(b.salada), feijao = norm(b.feijao), farofa = norm(b.farofa), macarrao = norm(b.macarrao);
    const oneOf = (val, opts) => { const o = opts.filter(Boolean); return val == null || o.length === 0 || o.includes(val); };
    if (!oneOf(proteina, [card.proteina1, card.proteina2, card.proteina3]) || !oneOf(arroz, [card.arroz1, card.arroz2]) || !oneOf(salada, [card.salada1, card.salada2]) || !oneOf(feijao, [card.feijao1, card.feijao2]) || !oneOf(farofa, [card.farofa1, card.farofa2]) || !oneOf(macarrao, [card.macarrao1, card.macarrao2])) {
      return res.status(400).json({ erro: 'Opção fora do cardápio.' });
    }
    await pool.query(
      `INSERT INTO almoco_escolhas (cardapio_id, professor_id, proteina, arroz, salada, feijao, farofa, macarrao, atualizado_em)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())
       ON CONFLICT (cardapio_id, professor_id) DO UPDATE SET
         proteina=EXCLUDED.proteina, arroz=EXCLUDED.arroz, salada=EXCLUDED.salada, feijao=EXCLUDED.feijao, farofa=EXCLUDED.farofa, macarrao=EXCLUDED.macarrao, atualizado_em=NOW()`,
      [cardapioId, prof, proteina, arroz, salada, feijao, farofa, macarrao]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro escolha almoco:', e); res.status(500).json({ erro: 'Erro ao salvar a escolha.' }); }
});
app.get('/professor/turmas', autenticar, somenteProfessor, async (req, res) => {
  try {
    const prof = escopoProfessor(req);
    const cond = prof === null ? '' : 'WHERE t.professor_id = $1';
    const params = prof === null ? [] : [prof];
    const r = await pool.query(
      `SELECT t.id, t.nome, t.semestre, t.turno, t.horario, t.status,
              n.nome AS nivel_nome, c.nome AS curso_nome,
              (SELECT COUNT(*) FROM matriculas m WHERE m.turma_id = t.id AND m.status = 'ativa') AS alunos
       FROM turmas t
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
       ${cond}
       ORDER BY t.semestre DESC, t.nome`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET professor/turmas:', e); res.status(500).json({ erro: 'Erro ao listar as turmas.' }); }
});

app.get('/professor/turmas/:id/alunos', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT m.id AS matricula_id, a.id AS aluno_id, a.nome, a.cpf
       FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
       WHERE m.turma_id = $1 AND m.status = 'ativa'
       ORDER BY a.nome`, [req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET alunos da turma:', e); res.status(500).json({ erro: 'Erro ao listar os alunos.' }); }
});

// --- Aulas / conteúdos ---
app.get('/professor/turmas/:id/aulas', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT au.id, au.data, au.conteudo, au.objetivo, au.metodologia, au.avaliacao, au.habilidades,
              (SELECT COUNT(*) FROM frequencias f WHERE f.aula_id = au.id) AS chamada_lancada,
              (SELECT COUNT(*) FROM frequencias f WHERE f.aula_id = au.id AND f.presente = FALSE) AS faltas
       FROM aulas au WHERE au.turma_id = $1 ORDER BY au.data DESC, au.id DESC`, [req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET aulas:', e); res.status(500).json({ erro: 'Erro ao listar as aulas.' }); }
});

app.post('/professor/turmas/:id/aulas', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const data = req.body.data;
    const conteudo = (req.body.conteudo || '').trim();
    if (!data) return res.status(400).json({ erro: 'Informe a data da aula.' });
    if (!conteudo) return res.status(400).json({ erro: 'Descreva o conteúdo trabalhado.' });
    const objetivo = (req.body.objetivo || '').trim() || null;
    const metodologia = (req.body.metodologia || '').trim() || null;
    const avaliacao = (req.body.avaliacao || '').trim() || null;
    const HAB = ['listening', 'speaking', 'writing', 'reading'];
    const habilidades = Array.isArray(req.body.habilidades) ? req.body.habilidades.filter(x => HAB.includes(x)) : [];
    const prof = escopoProfessor(req);
    const r = await pool.query(
      `INSERT INTO aulas (turma_id, data, conteudo, professor_id, objetivo, metodologia, avaliacao, habilidades, criado_em)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW()) RETURNING id`,
      [req.params.id, data, conteudo, prof, objetivo, metodologia, avaliacao, habilidades]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST aula:', e); res.status(500).json({ erro: 'Erro ao registrar a aula.' }); }
});

app.put('/professor/aulas/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const tId = await turmaDaAula(req.params.id);
    if (!tId) return res.status(404).json({ erro: 'Aula não encontrada.' });
    if (!await podeTurma(req, tId)) return res.status(403).json({ erro: 'Aula de turma não vinculada ao seu cadastro.' });
    const conteudo = (req.body.conteudo || '').trim();
    if (!conteudo) return res.status(400).json({ erro: 'Descreva o conteúdo trabalhado.' });
    const HAB = ['listening', 'speaking', 'writing', 'reading'];
    const habilidades = Array.isArray(req.body.habilidades) ? req.body.habilidades.filter(x => HAB.includes(x)) : [];
    await pool.query(
      `UPDATE aulas SET conteudo = $1, data = COALESCE($2, data),
              objetivo = $3, metodologia = $4, avaliacao = $5, habilidades = $6
         WHERE id = $7`,
      [conteudo, req.body.data || null,
       (req.body.objetivo || '').trim() || null,
       (req.body.metodologia || '').trim() || null,
       (req.body.avaliacao || '').trim() || null,
       habilidades, req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro PUT aula:', e); res.status(500).json({ erro: 'Erro ao atualizar a aula.' }); }
});

app.delete('/professor/aulas/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const tId = await turmaDaAula(req.params.id);
    if (!tId) return res.status(404).json({ erro: 'Aula não encontrada.' });
    if (!await podeTurma(req, tId)) return res.status(403).json({ erro: 'Aula de turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM aulas WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE aula:', e); res.status(500).json({ erro: 'Erro ao remover a aula.' }); }
});

// --- Chamada (frequência) ---
app.get('/professor/aulas/:id/chamada', autenticar, somenteProfessor, async (req, res) => {
  try {
    const tId = await turmaDaAula(req.params.id);
    if (!tId) return res.status(404).json({ erro: 'Aula não encontrada.' });
    if (!await podeTurma(req, tId)) return res.status(403).json({ erro: 'Aula de turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT m.id AS matricula_id, a.nome,
              COALESCE(f.presente, TRUE) AS presente, f.justificativa,
              COALESCE(f.justificada, FALSE) AS justificada,
              (f.id IS NOT NULL) AS lancado
       FROM matriculas m
       JOIN alunos a ON a.id = m.aluno_id
       LEFT JOIN frequencias f ON f.matricula_id = m.id AND f.aula_id = $2
       WHERE m.turma_id = $1 AND m.status = 'ativa'
       ORDER BY a.nome`, [tId, req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET chamada:', e); res.status(500).json({ erro: 'Erro ao carregar a chamada.' }); }
});

app.post('/professor/aulas/:id/chamada', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const tId = await turmaDaAula(req.params.id);
    if (!tId) { client.release(); return res.status(404).json({ erro: 'Aula não encontrada.' }); }
    if (!await podeTurma(req, tId)) { client.release(); return res.status(403).json({ erro: 'Aula de turma não vinculada ao seu cadastro.' }); }
    const lista = Array.isArray(req.body.presencas) ? req.body.presencas : [];
    if (!lista.length) { client.release(); return res.status(400).json({ erro: 'Nenhuma presença informada.' }); }
    await client.query('BEGIN');
    if (lista.length) {
      const vals = [], params = [];
      lista.forEach((p, i) => { const base = i * 4; vals.push(`($${base+1},$${base+2},$${base+3},$${base+4},NOW())`); params.push(req.params.id, Number(p.matricula_id), p.presente !== false, (p.justificativa || '').trim() || null); });
      await client.query(
        `INSERT INTO frequencias (aula_id, matricula_id, presente, justificativa, criado_em)
         VALUES ${vals.join(',')}
         ON CONFLICT (aula_id, matricula_id)
         DO UPDATE SET presente = EXCLUDED.presente, justificativa = EXCLUDED.justificativa`, params);
    }
    // Faltas com justificativa já DEFERIDA nesta data entram automaticamente como "justificada"
    await client.query(
      `UPDATE frequencias f
          SET justificada = TRUE, justificativa_falta_id = j.id
         FROM matriculas m, aulas au, justificativas_falta j
        WHERE f.aula_id = $1 AND f.presente = FALSE
          AND m.id = f.matricula_id AND au.id = f.aula_id
          AND j.aluno_id = m.aluno_id AND j.data_falta = au.data AND j.status = 'deferida'`,
      [req.params.id]);
    await client.query('COMMIT');
    client.release();
    res.json({ ok: true, registros: lista.length });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {}); client.release();
    console.error('Erro POST chamada:', e); res.status(500).json({ erro: 'Erro ao salvar a chamada.' });
  }
});

// --- Avaliações e notas ---
app.get('/professor/turmas/:id/avaliacoes', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT av.id, av.nome, av.peso, av.data,
              (SELECT COUNT(*) FROM notas n WHERE n.avaliacao_id = av.id) AS notas_lancadas
       FROM avaliacoes av WHERE av.turma_id = $1 ORDER BY av.data NULLS LAST, av.id`, [req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET avaliacoes:', e); res.status(500).json({ erro: 'Erro ao listar as avaliações.' }); }
});

app.post('/professor/turmas/:id/avaliacoes', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    if (req.usuario.perfil === 'professor') {
      return res.status(403).json({ erro: 'As avaliações são definidas pela coordenação. Use os botões do Sistema de Avaliação para criar as etapas do bimestre.' });
    }
    const nome = (req.body.nome || '').trim();
    if (!nome) return res.status(400).json({ erro: 'Informe o nome da avaliação.' });
    const peso = Number(req.body.peso) > 0 ? Number(req.body.peso) : 1;
    const r = await pool.query(
      `INSERT INTO avaliacoes (turma_id, nome, peso, data) VALUES ($1,$2,$3,$4) RETURNING id`,
      [req.params.id, nome, peso, req.body.data || null]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST avaliacao:', e); res.status(500).json({ erro: 'Erro ao criar a avaliação.' }); }
});

app.delete('/professor/avaliacoes/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const tId = await turmaDaAvaliacao(req.params.id);
    if (!tId) return res.status(404).json({ erro: 'Avaliação não encontrada.' });
    if (!await podeTurma(req, tId)) return res.status(403).json({ erro: 'Avaliação de turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM avaliacoes WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE avaliacao:', e); res.status(500).json({ erro: 'Erro ao remover a avaliação.' }); }
});

app.get('/professor/avaliacoes/:id/notas', autenticar, somenteProfessor, async (req, res) => {
  try {
    const tId = await turmaDaAvaliacao(req.params.id);
    if (!tId) return res.status(404).json({ erro: 'Avaliação não encontrada.' });
    if (!await podeTurma(req, tId)) return res.status(403).json({ erro: 'Avaliação de turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT m.id AS matricula_id, a.nome, n.nota
       FROM matriculas m
       JOIN alunos a ON a.id = m.aluno_id
       LEFT JOIN notas n ON n.matricula_id = m.id AND n.avaliacao_id = $2
       WHERE m.turma_id = $1 AND m.status = 'ativa'
       ORDER BY a.nome`, [tId, req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET notas:', e); res.status(500).json({ erro: 'Erro ao carregar as notas.' }); }
});

app.post('/professor/avaliacoes/:id/notas', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    const tId = await turmaDaAvaliacao(req.params.id);
    if (!tId) { client.release(); return res.status(404).json({ erro: 'Avaliação não encontrada.' }); }
    if (!await podeTurma(req, tId)) { client.release(); return res.status(403).json({ erro: 'Avaliação de turma não vinculada ao seu cadastro.' }); }
    const lista = Array.isArray(req.body.notas) ? req.body.notas : [];
    await client.query('BEGIN');
    for (const item of lista) {
      const mId = Number(item.matricula_id);
      if (item.nota === '' || item.nota === null || item.nota === undefined) {
        await client.query(`DELETE FROM notas WHERE avaliacao_id = $1 AND matricula_id = $2`, [req.params.id, mId]);
        continue;
      }
      const valor = Number(item.nota);
      if (!(valor >= 0 && valor <= 10)) { await client.query('ROLLBACK'); client.release(); return res.status(400).json({ erro: 'As notas devem estar entre 0 e 10.' }); }
      await client.query(
        `INSERT INTO notas (avaliacao_id, matricula_id, nota, lancada_por)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (avaliacao_id, matricula_id)
         DO UPDATE SET nota = EXCLUDED.nota, lancada_por = EXCLUDED.lancada_por, lancada_em = NOW()`,
        [req.params.id, mId, valor, req.usuario.id]);
    }
    await client.query('COMMIT'); client.release();
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {}); client.release();
    console.error('Erro POST notas:', e); res.status(500).json({ erro: 'Erro ao salvar as notas.' });
  }
});

// --- Avisos do professor (turma ou aluno) ---
app.post('/professor/avisos', autenticar, somenteProfessor, async (req, res) => {
  try {
    const escopo = req.body.escopo === 'aluno' ? 'aluno' : 'turma';
    const titulo = (req.body.titulo || '').trim();
    const mensagem = (req.body.mensagem || '').trim();
    if (!titulo || !mensagem) return res.status(400).json({ erro: 'Informe o título e a mensagem.' });
    const turmaId = Number(req.body.turma_id) || null;
    if (!turmaId) return res.status(400).json({ erro: 'Selecione a turma.' });
    if (!await podeTurma(req, turmaId)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const alunoId = escopo === 'aluno' ? (Number(req.body.aluno_id) || null) : null;
    if (escopo === 'aluno' && !alunoId) return res.status(400).json({ erro: 'Selecione o aluno.' });
    const r = await pool.query(
      `INSERT INTO avisos (autor_id, escopo, turma_id, aluno_id, titulo, mensagem)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [req.usuario.id, escopo, turmaId, alunoId, titulo, mensagem]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST aviso professor:', e); res.status(500).json({ erro: 'Erro ao publicar o aviso.' }); }
});

app.get('/professor/avisos', autenticar, somenteProfessor, async (req, res) => {
  try {
    const turmaId = Number(req.query.turma_id) || null;
    if (!turmaId) return res.status(400).json({ erro: 'Selecione a turma.' });
    if (!await podeTurma(req, turmaId)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT av.id, av.escopo, av.titulo, av.mensagem, av.criado_em, a.nome AS aluno_nome
       FROM avisos av LEFT JOIN alunos a ON a.id = av.aluno_id
       WHERE av.turma_id = $1 ORDER BY av.criado_em DESC`, [turmaId]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET avisos professor:', e); res.status(500).json({ erro: 'Erro ao listar os avisos.' }); }
});

app.delete('/professor/avisos/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const a = await pool.query(`SELECT turma_id FROM avisos WHERE id = $1`, [req.params.id]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Aviso não encontrado.' });
    if (a.rows[0].turma_id && !await podeTurma(req, a.rows[0].turma_id)) return res.status(403).json({ erro: 'Aviso de turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM avisos WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE aviso professor:', e); res.status(500).json({ erro: 'Erro ao remover o aviso.' }); }
});

// --- Ocorrências por aluno ---
app.get('/professor/ocorrencias', autenticar, somenteProfessor, async (req, res) => {
  try {
    const cond = [], params = [];
    if (req.query.turma_id) {
      if (!await podeTurma(req, req.query.turma_id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
      params.push(Number(req.query.turma_id)); cond.push(`o.turma_id = $${params.length}`);
    } else {
      const prof = escopoProfessor(req);
      if (prof !== null) { params.push(prof); cond.push(`o.professor_id = $${params.length}`); }
    }
    if (req.query.aluno_id) { params.push(Number(req.query.aluno_id)); cond.push(`o.aluno_id = $${params.length}`); }
    const where = cond.length ? 'WHERE ' + cond.join(' AND ') : '';
    const r = await pool.query(
      `SELECT o.id, o.data, o.tipo, o.titulo, o.descricao, o.visivel_responsavel,
              a.nome AS aluno_nome, t.nome AS turma_nome
       FROM ocorrencias o
       JOIN alunos a ON a.id = o.aluno_id
       LEFT JOIN turmas t ON t.id = o.turma_id
       ${where} ORDER BY o.data DESC, o.id DESC`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET ocorrencias:', e); res.status(500).json({ erro: 'Erro ao listar as ocorrências.' }); }
});

app.post('/professor/ocorrencias', autenticar, somenteProfessor, async (req, res) => {
  try {
    const alunoId = Number(req.body.aluno_id);
    const turmaId = Number(req.body.turma_id) || null;
    const titulo = (req.body.titulo || '').trim();
    const descricao = (req.body.descricao || '').trim();
    if (!alunoId) return res.status(400).json({ erro: 'Selecione o aluno.' });
    if (!titulo || !descricao) return res.status(400).json({ erro: 'Informe o título e a descrição.' });
    if (turmaId && !await podeTurma(req, turmaId)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const tipos = ['comportamento','pedagogica','elogio','saude','outro'];
    const tipo = tipos.includes(req.body.tipo) ? req.body.tipo : 'pedagogica';
    const r = await pool.query(
      `INSERT INTO ocorrencias (aluno_id, turma_id, professor_id, data, tipo, titulo, descricao, visivel_responsavel)
       VALUES ($1,$2,$3,COALESCE($4, CURRENT_DATE),$5,$6,$7,$8) RETURNING id`,
      [alunoId, turmaId, escopoProfessor(req), req.body.data || null, tipo, titulo, descricao,
       req.body.visivel_responsavel !== false]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST ocorrencia:', e); res.status(500).json({ erro: 'Erro ao registrar a ocorrência.' }); }
});

app.delete('/professor/ocorrencias/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const o = await pool.query(`SELECT turma_id FROM ocorrencias WHERE id = $1`, [req.params.id]);
    if (!o.rows.length) return res.status(404).json({ erro: 'Ocorrência não encontrada.' });
    if (o.rows[0].turma_id && !await podeTurma(req, o.rows[0].turma_id)) return res.status(403).json({ erro: 'Ocorrência de turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM ocorrencias WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE ocorrencia:', e); res.status(500).json({ erro: 'Erro ao remover a ocorrência.' }); }
});

// --- Atividades para casa (link + arquivos) ---
app.get('/professor/turmas/:id/atividades', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(
      `SELECT at.id, at.titulo, at.descricao, at.link, at.data_entrega, at.criado_em,
              COALESCE(json_agg(json_build_object('id', ar.id, 'nome', ar.nome, 'mime', ar.mime, 'tamanho', ar.tamanho)
                       ORDER BY ar.id) FILTER (WHERE ar.id IS NOT NULL), '[]') AS arquivos
       FROM atividades at
       LEFT JOIN atividade_arquivos ar ON ar.atividade_id = at.id
       WHERE at.turma_id = $1
       GROUP BY at.id ORDER BY at.criado_em DESC`, [req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET atividades:', e); res.status(500).json({ erro: 'Erro ao listar as atividades.' }); }
});

app.post('/professor/turmas/:id/atividades', autenticar, somenteProfessor, async (req, res) => {
  const client = await pool.connect();
  try {
    if (!await podeTurma(req, req.params.id)) { client.release(); return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' }); }
    const titulo = (req.body.titulo || '').trim();
    if (!titulo) { client.release(); return res.status(400).json({ erro: 'Informe o título da atividade.' }); }
    const arquivos = Array.isArray(req.body.arquivos) ? req.body.arquivos : [];
    for (const f of arquivos) {
      if (!MIMES_OK[f.mime]) { client.release(); return res.status(400).json({ erro: `Formato não permitido: ${f.nome || f.mime}. Aceitos: foto, PDF e Word.` }); }
      const bytes = Buffer.byteLength(String(f.base64 || ''), 'base64');
      if (bytes > LIMITE_ARQUIVO) { client.release(); return res.status(400).json({ erro: `O arquivo ${f.nome} passa de 5 MB.` }); }
    }
    await client.query('BEGIN');
    const r = await client.query(
      `INSERT INTO atividades (turma_id, professor_id, titulo, descricao, link, data_entrega)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [req.params.id, escopoProfessor(req), titulo, (req.body.descricao || '').trim() || null,
       (req.body.link || '').trim() || null, req.body.data_entrega || null]);
    const atId = r.rows[0].id;
    for (const f of arquivos) {
      const buf = Buffer.from(String(f.base64 || ''), 'base64');
      await client.query(
        `INSERT INTO atividade_arquivos (atividade_id, nome, mime, tamanho, conteudo) VALUES ($1,$2,$3,$4,$5)`,
        [atId, (f.nome || 'arquivo').slice(0, 180), f.mime, buf.length, buf]);
    }
    await client.query('COMMIT'); client.release();
    res.status(201).json({ id: atId, arquivos: arquivos.length });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {}); client.release();
    console.error('Erro POST atividade:', e); res.status(500).json({ erro: 'Erro ao publicar a atividade.' });
  }
});

app.delete('/professor/atividades/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const a = await pool.query(`SELECT turma_id FROM atividades WHERE id = $1`, [req.params.id]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Atividade não encontrada.' });
    if (!await podeTurma(req, a.rows[0].turma_id)) return res.status(403).json({ erro: 'Atividade de turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM atividades WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE atividade:', e); res.status(500).json({ erro: 'Erro ao remover a atividade.' }); }
});

// Download de anexo (aceita token de professor/gestão ou de responsável, via header ou ?token=)
app.get('/arquivos/atividade/:id', async (req, res) => {
  try {
    const header = req.headers.authorization || '';
    const token = req.query.token || (header.startsWith('Bearer ') ? header.slice(7) : null);
    if (!token) return res.status(401).json({ erro: 'Token não fornecido.' });
    try { jwt.verify(token, JWT_SECRET); } catch { return res.status(401).json({ erro: 'Token inválido ou expirado.' }); }
    const r = await pool.query(`SELECT nome, mime, conteudo FROM atividade_arquivos WHERE id = $1`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Arquivo não encontrado.' });
    const f = r.rows[0];
    res.setHeader('Content-Type', f.mime);
    res.setHeader('Content-Disposition', `inline; filename*=UTF-8''${encodeURIComponent(f.nome)}`);
    res.send(f.conteudo);
  } catch (e) { console.error('Erro download anexo:', e); res.status(500).json({ erro: 'Erro ao baixar o arquivo.' }); }
});

// ---------- Declaração de Estudos (somente Gestão) ----------
app.post('/admin/declaracoes/estudos', autenticar, somenteGestao, async (req, res) => {
  try {
    const alunoId = Number(req.body.aluno_id);
    if (!alunoId) return res.status(400).json({ erro: 'Selecione o aluno.' });
    const modulos = Array.isArray(req.body.modulos)
      ? req.body.modulos.map(m => String(m || '').trim()).filter(Boolean)
      : [];
    if (!modulos.length) return res.status(400).json({ erro: 'Informe ao menos um módulo cursado.' });
    const a = await pool.query(`SELECT id, nome, cpf FROM alunos WHERE id = $1`, [alunoId]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const aluno = a.rows[0];
    // 1 módulo = 1 semestre letivo = 60 horas-aula
    const HORAS_POR_MODULO = 60;
    const totalSemestres = modulos.length;
    const cargaHoraria = totalSemestres * HORAS_POR_MODULO;
    const curso = (req.body.curso || 'Língua e Cultura Inglesa').trim();
    let codigo, ok = false;
    for (let i = 0; i < 6 && !ok; i++) {
      codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(`SELECT 1 FROM declaracoes WHERE codigo = $1`, [codigo]);
      if (!ex.rows.length) ok = true;
    }
    const ins = await pool.query(
      `INSERT INTO declaracoes (codigo, tipo, aluno_id, aluno_nome, aluno_cpf, curso, modulos, total_semestres, carga_horaria, emitida_por)
       VALUES ($1, 'estudos', $2, $3, $4, $5, $6::jsonb, $7, $8, $9)
       RETURNING codigo, emitida_em`,
      [codigo, alunoId, aluno.nome, aluno.cpf, curso, JSON.stringify(modulos), totalSemestres, cargaHoraria, req.usuario.id]);
    res.status(201).json({
      codigo: ins.rows[0].codigo, emitida_em: ins.rows[0].emitida_em,
      aluno_nome: aluno.nome, aluno_cpf: aluno.cpf, curso,
      modulos, total_semestres: totalSemestres, carga_horaria: cargaHoraria, horas_por_modulo: HORAS_POR_MODULO
    });
  } catch (e) { console.error('Erro declaração de estudos:', e); res.status(500).json({ erro: 'Erro ao emitir a declaração.' }); }
});

// ---------- Recibo e Termo de rematrícula ONLINE (somente Gestão) ----------
app.post('/admin/rematricula-online/emitir', autenticar, somenteGestao, async (req, res) => {
  try {
    const matriculaId = Number(req.body.matricula_id);
    const tipo = String(req.body.tipo || '').trim();
    if (!matriculaId) return res.status(400).json({ erro: 'Matrícula não informada.' });
    if (!['recibo', 'termo'].includes(tipo)) return res.status(400).json({ erro: 'Tipo de documento inválido.' });
    const mr = await pool.query(
      `SELECT m.id, t.semestre, a.id AS aluno_id, a.nome AS aluno_nome, a.cpf AS aluno_cpf,
              c.nome AS curso_nome, n.nome AS nivel_nome, t.nome AS turma_nome, t.turno
       FROM matriculas m
       JOIN alunos a ON a.id = m.aluno_id
       JOIN turmas t ON t.id = m.turma_id
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
       WHERE m.id = $1`, [matriculaId]);
    if (!mr.rows.length) return res.status(404).json({ erro: 'Matrícula não encontrada.' });
    const m = mr.rows[0];
    const rr = await pool.query(
      `SELECT r.id, r.nome
       FROM aluno_responsavel ar JOIN responsaveis r ON r.id = ar.responsavel_id
       WHERE ar.aluno_id = $1
       ORDER BY ar.responsavel_financeiro DESC NULLS LAST, ar.id ASC LIMIT 1`, [m.aluno_id]);
    const resp = rr.rows[0] || null;
    const valor = (tipo === 'recibo' && req.body.valor != null && req.body.valor !== '') ? Number(req.body.valor) : null;
    const forma = (tipo === 'recibo') ? (String(req.body.forma || '').trim() || null) : null;
    let codigo, ok = false;
    for (let i = 0; i < 6 && !ok; i++) {
      codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(
        `SELECT 1 FROM rematriculas_online WHERE codigo = $1 UNION ALL SELECT 1 FROM declaracoes WHERE codigo = $1`, [codigo]);
      if (!ex.rows.length) ok = true;
    }
    const ins = await pool.query(
      `INSERT INTO rematriculas_online
         (codigo, tipo, matricula_id, aluno_id, aluno_nome, aluno_cpf, responsavel_id, responsavel_nome,
          curso, nivel, turma, turno, semestre, valor, forma, emitida_por)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
       RETURNING codigo, emitida_em`,
      [codigo, tipo, matriculaId, m.aluno_id, m.aluno_nome, m.aluno_cpf, resp ? resp.id : null, resp ? resp.nome : null,
       m.curso_nome, m.nivel_nome, m.turma_nome, m.turno, m.semestre, valor, forma, req.usuario.id]);
    res.status(201).json({
      codigo: ins.rows[0].codigo, emitida_em: ins.rows[0].emitida_em, tipo,
      aluno_nome: m.aluno_nome, aluno_cpf: m.aluno_cpf, responsavel_nome: resp ? resp.nome : '',
      curso: m.curso_nome, nivel: m.nivel_nome, turma: m.turma_nome, turno: m.turno, semestre: m.semestre,
      valor, forma
    });
  } catch (e) { console.error('Erro emitir documento de rematrícula online:', e); res.status(500).json({ erro: 'Erro ao emitir o documento.' }); }
});

app.post('/admin/recibo-conta/emitir', autenticar, somenteGestao, async (req, res) => {
  try {
    const contaId = Number(req.body.conta_id);
    if (!contaId) return res.status(400).json({ erro: 'Lançamento não informado.' });
    const cr = await pool.query(
      `SELECT ct.id, ct.descricao, ct.competencia, ct.valor_final, ct.desconto_pontualidade, ct.juros,
              ct.valor_recebido, ct.forma_pagamento, ct.data_pagamento, ct.status,
              a.id AS aluno_id, COALESCE(a.nome, ct.cliente_nome) AS aluno_nome, a.cpf AS aluno_cpf,
              t.nome AS turma_nome, t.turno AS turno, t.semestre AS semestre
       FROM contas_receber ct
       LEFT JOIN alunos a ON a.id = ct.aluno_id
       LEFT JOIN matriculas m ON m.id = ct.matricula_id
       LEFT JOIN turmas t ON t.id = m.turma_id
       WHERE ct.id = $1`, [contaId]);
    if (!cr.rows.length) return res.status(404).json({ erro: 'Lançamento não encontrado.' });
    const ct = cr.rows[0];
    if (ct.status !== 'paga') return res.status(400).json({ erro: 'O recibo só pode ser emitido para um lançamento já pago.' });
    const desconto = Number(ct.desconto_pontualidade || 0);
    const juros = Number(ct.juros || 0);
    const valorBase = Number(ct.valor_final || 0);
    const valor = ct.valor_recebido != null ? Number(ct.valor_recebido) : +(valorBase - desconto + juros).toFixed(2);
    const referente = String(ct.descricao || '') + (ct.semestre ? (' · Semestre ' + ct.semestre) : (ct.competencia ? (' · ' + ct.competencia) : ''));
    const rr = await pool.query(
      `SELECT r.id, r.nome FROM aluno_responsavel ar JOIN responsaveis r ON r.id = ar.responsavel_id
       WHERE ar.aluno_id = $1 ORDER BY ar.responsavel_financeiro DESC NULLS LAST, ar.id ASC LIMIT 1`, [ct.aluno_id]);
    const resp = rr.rows[0] || null;
    let codigo, ok = false;
    for (let i = 0; i < 6 && !ok; i++) {
      codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(`SELECT 1 FROM rematriculas_online WHERE codigo = $1 UNION ALL SELECT 1 FROM declaracoes WHERE codigo = $1`, [codigo]);
      if (!ex.rows.length) ok = true;
    }
    const ins = await pool.query(
      `INSERT INTO rematriculas_online
         (codigo, tipo, conta_id, referente, aluno_id, aluno_nome, aluno_cpf, responsavel_id, responsavel_nome,
          turma, turno, semestre, valor, forma, emitida_por)
       VALUES ($1,'recibo_conta',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       RETURNING codigo, emitida_em`,
      [codigo, contaId, referente, ct.aluno_id, ct.aluno_nome, ct.aluno_cpf, resp ? resp.id : null, resp ? resp.nome : null,
       ct.turma_nome, ct.turno, ct.semestre, valor, ct.forma_pagamento, req.usuario.id]);
    res.status(201).json({
      codigo: ins.rows[0].codigo, emitida_em: ins.rows[0].emitida_em,
      aluno_nome: ct.aluno_nome, aluno_cpf: ct.aluno_cpf, referente,
      valor, valor_base: valorBase, desconto, juros, forma: ct.forma_pagamento,
      turma: ct.turma_nome, turno: ct.turno, data: ct.data_pagamento
    });
  } catch (e) { console.error('Erro emitir recibo online de conta:', e); res.status(500).json({ erro: 'Erro ao emitir o recibo.' }); }
});

// ===== Alunos formados / Certificados =====
app.get('/admin/formados', autenticar, somenteGestao, async (req, res) => {
  try {
    const busca = (req.query.busca || '').trim();
    const params = []; let where = '';
    if (busca) { params.push('%' + busca + '%'); where = 'WHERE nome_aluno ILIKE $1'; }
    const r = await pool.query(`SELECT * FROM formados ${where} ORDER BY entregue ASC, nome_aluno ASC`, params);
    res.json({ formados: r.rows });
  } catch (e) { console.error('Erro formados:', e); res.status(500).json({ erro: 'Erro ao listar os formados.' }); }
});
app.get('/admin/formados/:id', autenticar, somenteGestao, async (req, res) => {
  try { const r = await pool.query('SELECT * FROM formados WHERE id = $1', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Registro não encontrado.' });
    res.json(r.rows[0]); } catch (e) { console.error('Erro formado:', e); res.status(500).json({ erro: 'Erro ao buscar o registro.' }); }
});
app.post('/admin/formados', autenticar, somenteGestao, async (req, res) => {
  try {
    const bd = req.body || {}; const nome = (bd.nome_aluno != null ? String(bd.nome_aluno).trim() : '');
    if (!nome) return res.status(400).json({ erro: 'Informe o nome do aluno.' });
    const responsavel = (bd.responsavel != null ? String(bd.responsavel).trim() : '') || null;
    const ano = (bd.ano_conclusao != null ? String(bd.ano_conclusao).trim() : '') || null;
    const whatsapp = (bd.whatsapp != null ? String(bd.whatsapp).trim() : '') || null;
    const emitido = !!bd.certificado_emitido;
    if (bd.id) { const r = await pool.query(`UPDATE formados SET nome_aluno=$1, responsavel=$2, ano_conclusao=$3, whatsapp=$4, certificado_emitido=$5, atualizado_em=NOW() WHERE id=$6 RETURNING *`, [nome, responsavel, ano, whatsapp, emitido, bd.id]);
      if (!r.rows.length) return res.status(404).json({ erro: 'Registro não encontrado.' }); return res.json(r.rows[0]); }
    const r = await pool.query(`INSERT INTO formados (nome_aluno, responsavel, ano_conclusao, whatsapp, certificado_emitido) VALUES ($1,$2,$3,$4,$5) RETURNING *`, [nome, responsavel, ano, whatsapp, emitido]);
    res.status(201).json(r.rows[0]);
  } catch (e) { console.error('Erro salvar formado:', e); res.status(500).json({ erro: 'Erro ao salvar o cadastro.' }); }
});
app.post('/admin/formados/:id/emissao', autenticar, somenteGestao, async (req, res) => {
  try { const emitido = !!(req.body || {}).certificado_emitido;
    const r = await pool.query(`UPDATE formados SET certificado_emitido=$1, atualizado_em=NOW() WHERE id=$2 RETURNING *`, [emitido, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Registro não encontrado.' }); res.json(r.rows[0]);
  } catch (e) { console.error('Erro emissao certificado:', e); res.status(500).json({ erro: 'Erro ao atualizar a emissão.' }); }
});
app.post('/admin/formados/:id/entrega', autenticar, somenteGestao, async (req, res) => {
  try { const bd = req.body || {}; const entregue = !!bd.entregue;
    const hoje = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Fortaleza' });
    const data = entregue ? (bd.data_entrega ? String(bd.data_entrega).slice(0, 10) : hoje) : null;
    const quem = entregue ? ((bd.responsavel_recebeu != null ? String(bd.responsavel_recebeu).trim() : '') || null) : null;
    const r = await pool.query(`UPDATE formados SET entregue=$1, data_entrega=$2, responsavel_recebeu=$3, certificado_emitido = CASE WHEN $1 THEN TRUE ELSE certificado_emitido END, atualizado_em=NOW() WHERE id=$4 RETURNING *`, [entregue, data, quem, req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Registro não encontrado.' }); res.json(r.rows[0]);
  } catch (e) { console.error('Erro entrega certificado:', e); res.status(500).json({ erro: 'Erro ao atualizar a entrega.' }); }
});
app.delete('/admin/formados/:id', autenticar, somenteGestao, async (req, res) => {
  try { const r = await pool.query('DELETE FROM formados WHERE id = $1 RETURNING id', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Registro não encontrado.' }); res.json({ ok: true });
  } catch (e) { console.error('Erro excluir formado:', e); res.status(500).json({ erro: 'Erro ao excluir.' }); }
});
// ===== Correção de Faltas (master corrige a chamada lançada pelo professor) =====
app.get('/admin/aulas/:id/chamada', autenticar, somenteGestao, async (req, res) => {
  try {
    const a = await pool.query(`SELECT a.id, a.data, a.conteudo, a.turma_id, t.nome AS turma_nome FROM aulas a JOIN turmas t ON t.id=a.turma_id WHERE a.id=$1`, [req.params.id]);
    if (!a.rows.length) return res.status(404).json({ erro: 'Aula não encontrada.' });
    const tId = a.rows[0].turma_id;
    const r = await pool.query(
      `SELECT m.id AS matricula_id, al.nome,
              COALESCE(f.presente, TRUE) AS presente, f.justificativa,
              COALESCE(f.justificada, FALSE) AS justificada, (f.id IS NOT NULL) AS lancado
       FROM matriculas m JOIN alunos al ON al.id = m.aluno_id
       LEFT JOIN frequencias f ON f.matricula_id = m.id AND f.aula_id = $2
       WHERE m.turma_id = $1 AND m.status = 'ativa' ORDER BY al.nome`, [tId, req.params.id]);
    res.json({ aula: a.rows[0], alunos: r.rows });
  } catch (e) { console.error('Erro GET chamada admin:', e); res.status(500).json({ erro: 'Erro ao carregar a chamada.' }); }
});
app.post('/admin/aulas/:id/chamada', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const a = await client.query(`SELECT id FROM aulas WHERE id=$1`, [req.params.id]);
    if (!a.rows.length) { client.release(); return res.status(404).json({ erro: 'Aula não encontrada.' }); }
    const lista = Array.isArray(req.body.presencas) ? req.body.presencas : [];
    if (!lista.length) { client.release(); return res.status(400).json({ erro: 'Nenhuma presença informada.' }); }
    await client.query('BEGIN');
    for (const p of lista) {
      await client.query(
        `INSERT INTO frequencias (aula_id, matricula_id, presente, justificativa) VALUES ($1,$2,$3,$4)
         ON CONFLICT (aula_id, matricula_id) DO UPDATE SET presente = EXCLUDED.presente, justificativa = EXCLUDED.justificativa`,
        [req.params.id, Number(p.matricula_id), p.presente !== false, (p.justificativa || '').trim() || null]);
    }
    await client.query(
      `UPDATE frequencias f SET justificada = TRUE, justificativa_falta_id = j.id
         FROM matriculas m, aulas au, justificativas_falta j
        WHERE f.aula_id = $1 AND f.presente = FALSE AND m.id = f.matricula_id AND au.id = f.aula_id
          AND j.aluno_id = m.aluno_id AND j.data_falta = au.data AND j.status = 'deferida'`, [req.params.id]);
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, registros: lista.length });
  } catch (e) { try { await client.query('ROLLBACK'); } catch(_){} client.release(); console.error('Erro POST chamada admin:', e); res.status(500).json({ erro: 'Erro ao salvar a correção.' }); }
});

// ===== Ajustes de Notas (Gestão corrige notas diretamente) =====
app.get('/admin/turmas/:id/notas-grade', autenticar, somenteGestao, async (req, res) => {
  try {
    const t = await pool.query(`SELECT id, nome FROM turmas WHERE id = $1`, [req.params.id]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const avs = await pool.query(
      `SELECT id, nome, peso, bimestre, substitui_avaliacao_id, (nome ILIKE '%desempenho%plataforma%') AS auto
         FROM avaliacoes WHERE turma_id = $1 ORDER BY bimestre NULLS FIRST, id`, [req.params.id]);
    const alunos = await pool.query(
      `SELECT m.id AS matricula_id, a.id AS aluno_id, a.nome FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
        WHERE m.turma_id = $1 AND m.status = 'ativa' ORDER BY a.nome`, [req.params.id]);
    const notas = await pool.query(
      `SELECT n.avaliacao_id, n.matricula_id, n.nota, n.manual
         FROM notas n JOIN avaliacoes av ON av.id = n.avaliacao_id WHERE av.turma_id = $1`, [req.params.id]);
    const mapa = {};
    notas.rows.forEach(n => { (mapa[n.matricula_id] = mapa[n.matricula_id] || {})[n.avaliacao_id] = { nota: Number(n.nota), manual: n.manual }; });
    res.json({ turma: t.rows[0], avaliacoes: avs.rows, alunos: alunos.rows.map(al => ({ matricula_id: al.matricula_id, aluno_id: al.aluno_id, nome: al.nome, notas: mapa[al.matricula_id] || {} })) });
  } catch (e) { console.error('Erro grade de notas:', e); res.status(500).json({ erro: 'Erro ao carregar as notas.' }); }
});

app.get('/admin/alunos/:id/english-platform-desempenho', autenticar, somenteGestao, async (req, res) => {
  try {
    const al = await pool.query(`SELECT id, nome FROM alunos WHERE id = $1`, [req.params.id]);
    if (!al.rows.length) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const r = await pool.query(
      `SELECT modulo_key, atividade_idx, estacao, concluida, respostas
         FROM english_platform_progresso
        WHERE aluno_id = $1
        ORDER BY modulo_key, atividade_idx, estacao`, [req.params.id]);
    res.json({ aluno: al.rows[0], itens: r.rows });
  } catch (e) { console.error('Erro desempenho EP (admin):', e); res.status(500).json({ erro: 'Erro ao carregar o desempenho do aluno.' }); }
});
app.post('/admin/notas', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const lista = Array.isArray(req.body.notas) ? req.body.notas : [];
    if (!lista.length) { client.release(); return res.status(400).json({ erro: 'Nenhuma nota informada.' }); }
    await client.query('BEGIN');
    let salvas = 0, removidas = 0;
    const upserts = [], deletes = [];
    for (const it of lista) {
      const av = Number(it.avaliacao_id), mat = Number(it.matricula_id);
      if (!av || !mat) continue;
      const vazio = (it.nota === null || it.nota === '' || it.nota === undefined);
      if (vazio) { deletes.push([av, mat]); }
      else { let v = Number(String(it.nota).replace(',', '.')); if (!Number.isFinite(v)) continue; v = Math.max(0, Math.min(10, v)); upserts.push([av, mat, v]); }
    }
    if (upserts.length) {
      const vals = [], params = [];
      upserts.forEach((u, i) => { const base = i * 4; vals.push(`($${base+1},$${base+2},$${base+3},TRUE,$${base+4},NOW())`); params.push(u[0], u[1], u[2], req.usuario.id); });
      const r = await client.query(
        `INSERT INTO notas (avaliacao_id, matricula_id, nota, manual, lancada_por, lancada_em)
         VALUES ${vals.join(',')}
         ON CONFLICT (avaliacao_id, matricula_id)
         DO UPDATE SET nota = EXCLUDED.nota, manual = TRUE, lancada_por = EXCLUDED.lancada_por, lancada_em = NOW()`, params);
      salvas = r.rowCount;
    }
    if (deletes.length) {
      const conds = deletes.map((d, i) => `(avaliacao_id = $${i*2+1} AND matricula_id = $${i*2+2})`).join(' OR ');
      const params = []; deletes.forEach(d => { params.push(d[0], d[1]); });
      const r = await client.query(`DELETE FROM notas WHERE ${conds}`, params);
      removidas = r.rowCount;
    }
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, salvas, removidas });
  } catch (e) { try { await client.query('ROLLBACK'); } catch(_){} client.release(); console.error('Erro salvar ajustes de notas:', e); res.status(500).json({ erro: 'Erro ao salvar os ajustes.' }); }
});

// ===== Pontuação automática (+1 / +2 / +3) — EXCLUSIVA da avaliação "Desempenho na Plataforma" =====
// Soma pontos à nota atual (limite 10) de um aluno ou de toda a turma; marca a nota como manual.
// As demais avaliações só aceitam ajuste manual (via POST /admin/notas).
app.post('/admin/avaliacoes/:id/bonus', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const avId = Number(req.params.id);
    const pontos = Number(req.body.pontos);
    if (![1, 2, 3].includes(pontos)) { client.release(); return res.status(400).json({ erro: 'A pontuação deve ser 1, 2 ou 3.' }); }
    const av = await client.query(
      `SELECT id, turma_id, (nome ILIKE '%desempenho%plataforma%') AS auto FROM avaliacoes WHERE id = $1`, [avId]);
    if (!av.rows.length) { client.release(); return res.status(404).json({ erro: 'Avaliação não encontrada.' }); }
    if (!av.rows[0].auto) { client.release(); return res.status(400).json({ erro: 'A pontuação automática (+1/+2/+3) é exclusiva da avaliação da English Platform. As demais notas são ajustadas manualmente.' }); }
    const turmaId = av.rows[0].turma_id;
    let matriculas;
    if (req.body.matricula_id) {
      const m = await client.query(`SELECT id FROM matriculas WHERE id = $1 AND turma_id = $2 AND status = 'ativa'`, [Number(req.body.matricula_id), turmaId]);
      if (!m.rows.length) { client.release(); return res.status(404).json({ erro: 'Matrícula não encontrada nesta turma (ou inativa).' }); }
      matriculas = m.rows.map(r => r.id);
    } else {
      const m = await client.query(`SELECT id FROM matriculas WHERE turma_id = $1 AND status = 'ativa'`, [turmaId]);
      if (!m.rows.length) { client.release(); return res.status(400).json({ erro: 'Nenhum aluno ativo nesta turma.' }); }
      matriculas = m.rows.map(r => r.id);
    }
    await client.query('BEGIN');
    let afetadas = 0;
    for (const mat of matriculas) {
      const r = await client.query(
        `INSERT INTO notas (avaliacao_id, matricula_id, nota, manual, lancada_por, lancada_em)
           VALUES ($1, $2, LEAST(10, $3::numeric), TRUE, $4, NOW())
         ON CONFLICT (avaliacao_id, matricula_id)
           DO UPDATE SET nota = LEAST(10, notas.nota + $3::numeric), manual = TRUE, lancada_por = $4, lancada_em = NOW()`,
        [avId, mat, pontos, req.usuario.id]);
      afetadas += r.rowCount;
    }
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, afetadas, pontos, escopo: req.body.matricula_id ? 'aluno' : 'turma' });
  } catch (e) { try { await client.query('ROLLBACK'); } catch (_) {} client.release(); console.error('Erro pontuacao automatica:', e); res.status(500).json({ erro: 'Erro ao aplicar a pontuação.' }); }
});

// ===== Notas da Plataforma: prévia e lançamento manual (turma + período de atividades) =====
async function rodarPrevia(turmaId, inicio, fim) {
  const q = await pool.query(
    `WITH alu AS (
       SELECT m.id AS matricula_id, m.aluno_id, a.nome
         FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
        WHERE m.turma_id = $1 AND m.status = 'ativa'
     ),
     lim AS (
       SELECT ($2::date::timestamp AT TIME ZONE 'America/Fortaleza') AS ini,
              (($3::date + INTERVAL '1 day')::timestamp AT TIME ZONE 'America/Fortaleza') AS f
     ),
     pacts AS (
       SELECT DISTINCT p.atividade_idx
         FROM english_platform_progresso p, lim
        WHERE p.estacao <> 'resumo'
          AND p.atualizado_em >= lim.ini AND p.atualizado_em < lim.f
          AND p.aluno_id IN (SELECT aluno_id FROM alu)
     ),
     scored AS (
       SELECT p.aluno_id,
              COALESCE((p.respostas->>'acertos')::int,0) AS acertos,
              COALESCE((p.respostas->>'total')::int,0)  AS total
         FROM english_platform_progresso p, lim
        WHERE p.estacao IN ('listening','vocab','check')
          AND p.respostas ? 'total' AND (p.respostas->>'total') ~ '^[0-9]+$'
          AND p.atividade_idx IN (SELECT atividade_idx FROM pacts)
          AND p.aluno_id IN (SELECT aluno_id FROM alu)
          AND p.atualizado_em < lim.f
     )
     SELECT al.matricula_id, al.nome,
            COALESCE((SELECT SUM(sc.acertos) FROM scored sc WHERE sc.aluno_id = al.aluno_id),0)::int AS acertos,
            COALESCE((SELECT SUM(sc.total)   FROM scored sc WHERE sc.aluno_id = al.aluno_id),0)::int AS total,
            (SELECT COUNT(*) FROM pacts)::int AS nact
       FROM alu al ORDER BY al.nome`, [turmaId, inicio, fim]);
  return q.rows;
}
async function previaDesempenho(turmaId, inicio, fim) {
  let rows = await rodarPrevia(turmaId, inicio, fim);
  let janela = true;
  // Rede de segurança: se nenhuma atividade foi trabalhada na janela escolhida,
  // considera tudo até a data final (evita notas zeradas por engano).
  if (rows.length && Number(rows[0].nact) === 0) { rows = await rodarPrevia(turmaId, '1900-01-01', fim); janela = false; }
  const atividades = rows.length ? Number(rows[0].nact) : 0;
  const alunos = rows.map(r => {
    const total = Number(r.total) || 0;
    const acertos = Number(r.acertos) || 0;
    const corrigido = total > 0;
    const pct = corrigido ? Math.min(100, Math.round(acertos / total * 100)) : null;
    const nota = corrigido ? Math.min(10, Math.round(pct) / 10) : null;
    return { matricula_id: r.matricula_id, nome: r.nome, acertos, total, corrigido, pct, nota };
  });
  return { alunos, atividades, janela };
}
app.get('/admin/turmas/:id/desempenho-previa', autenticar, somenteGestao, async (req, res) => {
  try {
    const inicio = String(req.query.inicio || '').slice(0, 10), fim = String(req.query.fim || '').slice(0, 10);
    if (!inicio || !fim) return res.status(400).json({ erro: 'Informe o período inicial e final.' });
    const t = await pool.query(`SELECT id, nome FROM turmas WHERE id = $1`, [req.params.id]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    const prev = await previaDesempenho(req.params.id, inicio, fim);
    res.json({ turma: t.rows[0], inicio, fim, atividades: prev.atividades, janela: prev.janela, alunos: prev.alunos });
  } catch (e) { console.error('Erro prévia desempenho:', e); res.status(500).json({ erro: 'Erro ao gerar a prévia.' }); }
});
app.post('/admin/turmas/:id/desempenho-lancar', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const inicio = String(req.body.inicio || '').slice(0, 10), fim = String(req.body.fim || '').slice(0, 10), bimestre = Number(req.body.bimestre) || 1;
    if (!inicio || !fim) { client.release(); return res.status(400).json({ erro: 'Informe o período inicial e final.' }); }
    // Resolve (ou cria) a avaliação "Desempenho na Plataforma" deste bimestre.
    // Autocorreção: se a turma não teve o modelo aplicado, ou teve antes da coluna
    // bimestre existir, cria/adota a avaliação em vez de falhar o lançamento.
    let avId;
    const av = await pool.query(
      `SELECT id FROM avaliacoes WHERE turma_id = $1 AND bimestre = $2 AND nome ILIKE '%desempenho%plataforma%' ORDER BY id LIMIT 1`,
      [req.params.id, bimestre]);
    if (av.rows.length) {
      avId = av.rows[0].id;
    } else {
      // avaliação pode existir sem bimestre (criada antes da coluna) — adota-a para este bimestre
      const avNull = await pool.query(
        `SELECT id FROM avaliacoes WHERE turma_id = $1 AND bimestre IS NULL AND nome ILIKE '%desempenho%plataforma%' ORDER BY id LIMIT 1`,
        [req.params.id]);
      if (avNull.rows.length) {
        avId = avNull.rows[0].id;
        await pool.query(`UPDATE avaliacoes SET bimestre = $1 WHERE id = $2`, [bimestre, avId]);
      } else {
        // cria a avaliação a partir do modelo (peso do modelo; 1 como padrão)
        const modelo = await getConfig('sistema_avaliacao', null);
        const etapas = (modelo && modelo.etapas && modelo.etapas[String(bimestre)]) || [];
        const et = etapas.find(e => /desempenho.*plataforma/i.test(e && e.nome || ''));
        const peso = et && Number(et.peso) > 0 ? Number(et.peso) : 1;
        const ins = await pool.query(
          `INSERT INTO avaliacoes (turma_id, nome, peso, bimestre) VALUES ($1,$2,$3,$4) RETURNING id`,
          [req.params.id, 'Desempenho na Plataforma', peso, bimestre]);
        avId = ins.rows[0].id;
      }
    }
    const alunos = (await previaDesempenho(req.params.id, inicio, fim)).alunos;
    const comNota = alunos.filter(a => a.nota != null);
    await client.query('BEGIN');
    let lancadas = 0;
    if (comNota.length) {
      const vals = [], params = [];
      comNota.forEach((a, i) => { const base = i * 4; vals.push(`($${base+1},$${base+2},$${base+3},FALSE,$${base+4},NOW())`); params.push(avId, a.matricula_id, a.nota, req.usuario.id); });
      const u = await client.query(
        `INSERT INTO notas (avaliacao_id, matricula_id, nota, manual, lancada_por, lancada_em)
         VALUES ${vals.join(',')}
         ON CONFLICT (avaliacao_id, matricula_id)
         DO UPDATE SET nota = EXCLUDED.nota, lancada_por = EXCLUDED.lancada_por, lancada_em = NOW()
         WHERE notas.manual = FALSE`, params);
      lancadas = u.rowCount;
    }
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, lancadas, total: alunos.length, sem_correcao: alunos.length - comNota.length });
  } catch (e) { try { await client.query('ROLLBACK'); } catch(_){} client.release(); console.error('Erro lançar desempenho:', e); res.status(500).json({ erro: 'Erro ao lançar as notas.' }); }
});

// Reprocessa a nota "Desempenho na Plataforma" de UM aluno (matrícula) da turma, no período informado.
app.post('/admin/turmas/:id/desempenho-lancar-aluno', autenticar, somenteGestao, async (req, res) => {
  try {
    const matriculaId = Number(req.body.matricula_id);
    const inicio = String(req.body.inicio || '').slice(0, 10), fim = String(req.body.fim || '').slice(0, 10), bimestre = Number(req.body.bimestre) || 1;
    if (!matriculaId) return res.status(400).json({ erro: 'Informe o aluno (matrícula).' });
    if (!inicio || !fim) return res.status(400).json({ erro: 'Informe o período inicial e final.' });
    // Resolve (ou cria) a avaliação "Desempenho na Plataforma" do bimestre — mesma lógica do lançamento da turma.
    let avId;
    const av = await pool.query(
      `SELECT id FROM avaliacoes WHERE turma_id = $1 AND bimestre = $2 AND nome ILIKE '%desempenho%plataforma%' ORDER BY id LIMIT 1`,
      [req.params.id, bimestre]);
    if (av.rows.length) avId = av.rows[0].id;
    else {
      const avNull = await pool.query(
        `SELECT id FROM avaliacoes WHERE turma_id = $1 AND bimestre IS NULL AND nome ILIKE '%desempenho%plataforma%' ORDER BY id LIMIT 1`,
        [req.params.id]);
      if (avNull.rows.length) { avId = avNull.rows[0].id; await pool.query(`UPDATE avaliacoes SET bimestre = $1 WHERE id = $2`, [bimestre, avId]); }
      else {
        const modelo = await getConfig('sistema_avaliacao', null);
        const etapas = (modelo && modelo.etapas && modelo.etapas[String(bimestre)]) || [];
        const et = etapas.find(e => /desempenho.*plataforma/i.test(e && e.nome || ''));
        const peso = et && Number(et.peso) > 0 ? Number(et.peso) : 1;
        const ins = await pool.query(
          `INSERT INTO avaliacoes (turma_id, nome, peso, bimestre) VALUES ($1,$2,$3,$4) RETURNING id`,
          [req.params.id, 'Desempenho na Plataforma', peso, bimestre]);
        avId = ins.rows[0].id;
      }
    }
    const prev = await previaDesempenho(req.params.id, inicio, fim);
    const aluno = (prev.alunos || []).find(a => Number(a.matricula_id) === matriculaId);
    if (!aluno) return res.status(404).json({ erro: 'Aluno não encontrado nesta turma.' });
    if (aluno.nota == null) return res.json({ ok: true, lancada: false, sem_correcao: true, nota: null, nome: aluno.nome });
    const u = await pool.query(
      `INSERT INTO notas (avaliacao_id, matricula_id, nota, manual, lancada_por, lancada_em)
       VALUES ($1,$2,$3,FALSE,$4,NOW())
       ON CONFLICT (avaliacao_id, matricula_id)
       DO UPDATE SET nota = EXCLUDED.nota, lancada_por = EXCLUDED.lancada_por, lancada_em = NOW()
       WHERE notas.manual = FALSE`, [avId, matriculaId, aluno.nota, req.usuario.id]);
    res.json({ ok: true, lancada: u.rowCount > 0, preservada_manual: u.rowCount === 0, nota: aluno.nota, pct: aluno.pct, nome: aluno.nome });
  } catch (e) { console.error('Erro lançar desempenho aluno:', e); res.status(500).json({ erro: 'Erro ao reprocessar a nota do aluno.' }); }
});

// ---------- Portal dos Pais: acadêmico (professor -> responsável) ----------
async function vinculoOk(respId, alunoId) {
  const r = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`, [respId, alunoId]);
  return r.rows.length > 0;
}
async function matriculaAtivaDoAluno(alunoId) {
  const r = await pool.query(
    `SELECT m.id AS matricula_id, m.turma_id, t.nome AS turma_nome, t.semestre
     FROM matriculas m JOIN turmas t ON t.id = m.turma_id
     WHERE m.aluno_id = $1 AND m.status = 'ativa'
     ORDER BY m.id DESC LIMIT 1`, [alunoId]);
  return r.rows[0] || null;
}

app.get('/publico/portal/aluno/:id/faltas', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const mat = await matriculaAtivaDoAluno(alunoId);
    if (!mat) return res.json({ turma: null, itens: [], resumo: { aulas: 0, presencas: 0, faltas: 0, percentual: null } });
    const r = await pool.query(
      `SELECT au.id, au.data, au.conteudo, f.presente, f.justificativa
       FROM aulas au
       LEFT JOIN frequencias f ON f.aula_id = au.id AND f.matricula_id = $2
       WHERE au.turma_id = $1
       ORDER BY au.data DESC, au.id DESC`, [mat.turma_id, mat.matricula_id]);
    const lancadas = r.rows.filter(x => x.presente !== null);
    const faltas = lancadas.filter(x => x.presente === false).length;
    const presencas = lancadas.length - faltas;
    const percentual = lancadas.length ? Math.round((presencas / lancadas.length) * 100) : null;
    res.json({
      turma: mat.turma_nome, semestre: mat.semestre,
      itens: r.rows.filter(x => x.presente !== null),
      resumo: { aulas: lancadas.length, presencas, faltas, percentual }
    });
  } catch (e) { console.error('Erro portal faltas:', e); res.status(500).json({ erro: 'Erro ao carregar a frequência.' }); }
});

app.get('/publico/portal/aluno/:id/conteudos', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const mat = await matriculaAtivaDoAluno(alunoId);
    if (!mat) return res.json({ turma: null, itens: [] });
    const r = await pool.query(
      `SELECT au.id, au.data, au.conteudo FROM aulas au
       WHERE au.turma_id = $1 AND au.conteudo IS NOT NULL AND btrim(au.conteudo) <> ''
       ORDER BY au.data DESC, au.id DESC`, [mat.turma_id]);
    res.json({ turma: mat.turma_nome, semestre: mat.semestre, itens: r.rows });
  } catch (e) { console.error('Erro portal conteudos:', e); res.status(500).json({ erro: 'Erro ao carregar os conteúdos.' }); }
});

// Nome de etapa automática da Plataforma (nunca é alvo de substituição por reposição).
function ehEtapaPlataforma(nome){ return /desempenho.*plataforma/i.test(nome || ''); }

// Aplica a regra da 2ª Chamada/Reposição sobre as etapas regulares de um aluno (muta o array `etapas`,
// cada item {peso, nota(null=em branco), prova(bool)}). Para cada nota de reposição disponível:
//  - alvo elegível = apenas PROVAS (poupa a Plataforma automática);
//  - prioridade: etapa ZERO ou EM BRANCO; não havendo, a MENOR nota de prova abaixo de 7,0;
//  - substitui SOMENTE SE MELHORAR (mantém a maior; em branco conta como 0).
// Retorna true se alguma substituição foi aplicada.
function aplicarReposicoes(etapas, reposicoes){
  let aplicou = false;
  (reposicoes || []).slice().sort((a, b) => b - a).forEach(rep => {
    const cand = etapas.filter(e => e.prova);
    if (!cand.length) return;
    const zeros = cand.filter(e => e.nota == null || e.nota === 0);
    let alvo = null;
    if (zeros.length) alvo = zeros[0];                                   // zero/em branco tem prioridade
    else { const ab = cand.filter(e => e.nota != null && e.nota < 7).sort((a, b) => a.nota - b.nota); alvo = ab.length ? ab[0] : null; }
    if (!alvo) return;                                                   // nenhuma prova elegível: reposição não altera
    const atual = alvo.nota == null ? 0 : alvo.nota;
    if (rep > atual) { alvo.nota = rep; aplicou = true; }                // só se melhorar
  });
  return aplicou;
}

// Média de um bimestre a partir das linhas (avaliacoes+nota) de um aluno.
// DIVISOR FIXO: soma dos pesos de TODAS as etapas regulares; nota faltante = 0 (nunca divide por menos).
// A 2ª Chamada/Reposição (substitui_avaliacao_id != null) NÃO entra no divisor — ela substitui, por aluno,
// a nota zero/em branco ou a menor nota de prova abaixo de 7,0, e somente se melhorar (ver aplicarReposicoes).
function mediaBimDe(rows, bim){
  const linhas = rows.filter(x => (x.bimestre || 1) === bim);
  // Etapas regulares (contam na média): substitui_avaliacao_id == null. A Plataforma conta, mas é marcada prova:false.
  const etapas = linhas
    .filter(x => x.substitui_avaliacao_id == null)
    .map(x => ({ peso: Number(x.peso || 1), nota: x.nota != null ? Number(x.nota) : null, prova: !ehEtapaPlataforma(x.nome) }));
  if (!etapas.length) return null;                 // bimestre sem etapas definidas
  // Notas de 2ª chamada/reposição lançadas para este aluno (pode haver mais de uma).
  const reposicoes = linhas.filter(x => x.substitui_avaliacao_id != null && x.nota != null).map(x => Number(x.nota));
  aplicarReposicoes(etapas, reposicoes);
  let algumaNota = false, so = 0, sp = 0;
  etapas.forEach(e => {
    if (e.nota != null) algumaNota = true;
    so += (e.nota != null ? e.nota : 0) * e.peso;   // faltante = 0
    sp += e.peso;                                   // divisor inclui a etapa mesmo sem nota
  });
  if (!algumaNota) return null;                    // aluno sem nenhuma nota no bimestre: boletim mostra "—"
  return sp > 0 ? Number((so / sp).toFixed(2)) : null;
}
async function mediasDoAluno(turmaId, matriculaId){
  const r = await pool.query(
    `SELECT av.id, av.nome, av.peso, av.bimestre, av.substitui_avaliacao_id, n.nota
       FROM avaliacoes av LEFT JOIN notas n ON n.avaliacao_id = av.id AND n.matricula_id = $2
      WHERE av.turma_id = $1`, [turmaId, matriculaId]);
  return { 1: mediaBimDe(r.rows, 1), 2: mediaBimDe(r.rows, 2) };
}
function statusFinalLabel(resultado){
  return resultado === 'aprovado' ? 'Aprovado' : (resultado === 'recuperacao' ? 'Em recuperação' : (resultado === 'reprovado' ? 'Reprovado' : null));
}

// Portal do Professor — encerrar lançamento de notas: calcula M1, M2, Média Final = (M1+M2)/2
// e publica aos pais (>=7 Aprovado, <7 Em recuperação). Não trava a edição; reencerrar recalcula.
app.post('/professor/turmas/:id/encerrar-notas', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const mats = (await pool.query(
      `SELECT m.id, a.nome, a.codigo FROM matriculas m JOIN alunos a ON a.id = m.aluno_id
        WHERE m.turma_id = $1 AND m.status = 'ativa' ORDER BY a.nome`, [req.params.id])).rows;
    let publicados = 0, pendentes = 0; const itens = [];
    for (const m of mats) {
      const md = await mediasDoAluno(req.params.id, m.id);
      if (md[1] != null && md[2] != null) {
        const final = Number((((md[1] + md[2]) / 2)).toFixed(2));
        const resultado = final >= 7 ? 'aprovado' : 'recuperacao';
        await pool.query(`UPDATE matriculas SET media_final=$1, resultado=$2, notas_encerradas_em=NOW() WHERE id=$3`, [final, resultado, m.id]);
        publicados++;
        itens.push({ aluno: m.nome, codigo: m.codigo, m1: md[1], m2: md[2], media_final: final, resultado, status: statusFinalLabel(resultado) });
      } else {
        pendentes++;
        itens.push({ aluno: m.nome, codigo: m.codigo, m1: md[1], m2: md[2], media_final: null, resultado: null, status: null, pendente: true });
      }
    }
    res.json({ publicados, pendentes, total: mats.length, itens });
  } catch (e) { console.error('Erro encerrar notas:', e); res.status(500).json({ erro: 'Erro ao encerrar o lançamento de notas.' }); }
});

app.get('/publico/portal/aluno/:id/notas', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const mat = await matriculaAtivaDoAluno(alunoId);
    if (!mat) return res.json({ turma: null, itens: [], media: null });
    const r = await pool.query(
      `SELECT av.id, av.nome, av.peso, av.data, av.bimestre, av.substitui_avaliacao_id, n.nota
       FROM avaliacoes av
       LEFT JOIN notas n ON n.avaliacao_id = av.id AND n.matricula_id = $2
       WHERE av.turma_id = $1
       ORDER BY av.bimestre NULLS FIRST, av.data NULLS LAST, av.id`, [mat.turma_id, mat.matricula_id]);
    const medias = { 1: mediaBimDe(r.rows, 1), 2: mediaBimDe(r.rows, 2) };
    // Média Final: aparece aos pais só depois que o professor encerrou (publicou), porém é
    // calculada AO VIVO a partir das médias atuais dos dois bimestres — se uma nota mudar, acompanha.
    const fin = (await pool.query(`SELECT notas_encerradas_em FROM matriculas WHERE id=$1`, [mat.matricula_id])).rows[0] || {};
    let mediaFinal = null, statusFinal = null;
    if (fin.notas_encerradas_em && medias[1] != null && medias[2] != null) {
      mediaFinal = Number((((medias[1] + medias[2]) / 2)).toFixed(2));
      statusFinal = statusFinalLabel(mediaFinal >= 7 ? 'aprovado' : 'recuperacao');
    }
    // Transparência: para a avaliação "Desempenho na Plataforma" ainda sem nota oficial
    // lançada, anexa a nota PARCIAL (acerto puro já calculado) como prévia, em vez de "a corrigir".
    const isDesemp = (nome) => /desempenho.*plataforma/i.test(nome || '');
    let notaParcial = null;
    if (r.rows.some(x => isDesemp(x.nome) && x.nota == null)) {
      const pct = await computeDesempenhoPct(alunoId);
      if (pct != null) notaParcial = Math.min(10, Math.round(pct) / 10);
    }
    const itens = r.rows
      .filter(x => !(x.substitui_avaliacao_id != null && x.nota == null)) // esconde a linha de recuperacao de quem nao fez
      .map(x => {
        const auto = isDesemp(x.nome);
        return { ...x, auto, parcial: (auto && x.nota == null) ? notaParcial : null };
      });
    // Prévia (antes do encerramento oficial): média final provisória com base nas notas já lançadas
    // (pendências dentro de cada bimestre já contam como zero no cálculo da média do bimestre).
    // Serve para avisar os pais sobre a recuperação antes do fechamento do semestre.
    let previa = null;
    if (!fin.notas_encerradas_em) {
      const presentes = [medias[1], medias[2]].filter(v => v != null);
      if (presentes.length) {
        const pf = Number((presentes.reduce((a, b) => a + b, 0) / presentes.length).toFixed(2));
        previa = { media: pf, recuperacao: pf < 7, label: pf < 7 ? 'Precisará de recuperação' : 'Acima da média' };
      }
    }
    res.json({ turma: mat.turma_nome, semestre: mat.semestre, itens, medias, media: medias[1], media_final: mediaFinal, status_final: statusFinal, previa });
  } catch (e) { console.error('Erro portal notas:', e); res.status(500).json({ erro: 'Erro ao carregar as notas.' }); }
});

app.get('/publico/portal/aluno/:id/ocorrencias', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const r = await pool.query(
      `SELECT o.id, o.data, o.tipo, o.titulo, o.descricao, p.nome AS professor_nome, t.nome AS turma_nome
       FROM ocorrencias o
       LEFT JOIN professores p ON p.id = o.professor_id
       LEFT JOIN turmas t ON t.id = o.turma_id
       WHERE o.aluno_id = $1 AND o.visivel_responsavel = TRUE
       ORDER BY o.data DESC, o.id DESC`, [alunoId]);
    res.json(r.rows);
  } catch (e) { console.error('Erro portal ocorrencias:', e); res.status(500).json({ erro: 'Erro ao carregar as ocorrências.' }); }
});

app.get('/publico/portal/aluno/:id/atividades', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const mat = await matriculaAtivaDoAluno(alunoId);
    if (!mat) return res.json({ turma: null, itens: [] });
    const r = await pool.query(
      `SELECT at.id, at.titulo, at.descricao, at.link, at.data_entrega, at.criado_em,
              COALESCE(json_agg(json_build_object('id', ar.id, 'nome', ar.nome, 'mime', ar.mime, 'tamanho', ar.tamanho)
                       ORDER BY ar.id) FILTER (WHERE ar.id IS NOT NULL), '[]') AS arquivos
       FROM atividades at
       LEFT JOIN atividade_arquivos ar ON ar.atividade_id = at.id
       WHERE at.turma_id = $1
       GROUP BY at.id ORDER BY at.criado_em DESC`, [mat.turma_id]);
    res.json({ turma: mat.turma_nome, semestre: mat.semestre, itens: r.rows });
  } catch (e) { console.error('Erro portal atividades:', e); res.status(500).json({ erro: 'Erro ao carregar as atividades.' }); }
});

// ---------- Aula Virtual (professor cria; pais acessam) ----------
app.get('/professor/turmas/:id/aulas-virtuais', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const r = await pool.query(`SELECT * FROM aulas_virtuais WHERE turma_id = $1 ORDER BY data DESC, hora_inicio DESC NULLS LAST, id DESC`, [req.params.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET aulas-virtuais:', e); res.status(500).json({ erro: 'Erro ao listar as aulas virtuais.' }); }
});
app.post('/professor/turmas/:id/aulas-virtuais', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const data = String(req.body.data || '').slice(0, 10);
    if (!data) return res.status(400).json({ erro: 'Informe a data da aula.' });
    const prep = (l) => { l = String(l || '').trim(); if (!l) return null; return /^https?:\/\//i.test(l) ? l : 'https://' + l; };
    const l1 = prep(req.body.link1), l2 = prep(req.body.link2), l3 = prep(req.body.link3);
    if (!l1 && !l2 && !l3) return res.status(400).json({ erro: 'Informe ao menos um link de acesso.' });
    const r = await pool.query(
      `INSERT INTO aulas_virtuais (turma_id, professor_id, data, hora_inicio, hora_fim, link1, link2, link3, instrucoes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
      [req.params.id, escopoProfessor(req), data,
       String(req.body.hora_inicio || '').slice(0, 5) || null, String(req.body.hora_fim || '').slice(0, 5) || null,
       l1, l2, l3, String(req.body.instrucoes || '').trim() || null]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST aula-virtual:', e); res.status(500).json({ erro: 'Erro ao salvar a aula virtual.' }); }
});
app.delete('/professor/aulas-virtuais/:id', autenticar, somenteProfessor, async (req, res) => {
  try {
    const q = await pool.query(`SELECT turma_id FROM aulas_virtuais WHERE id = $1`, [req.params.id]);
    if (!q.rows.length) return res.status(404).json({ erro: 'Aula não encontrada.' });
    if (!await podeTurma(req, q.rows[0].turma_id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    await pool.query(`DELETE FROM aulas_virtuais WHERE id = $1`, [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE aula-virtual:', e); res.status(500).json({ erro: 'Erro ao excluir a aula virtual.' }); }
});
app.get('/publico/portal/aluno/:id/aulas-virtuais', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const mat = await matriculaAtivaDoAluno(alunoId);
    if (!mat) return res.json({ turma: null, itens: [] });
    const r = await pool.query(
      `SELECT id, data, hora_inicio, hora_fim, link1, link2, link3, instrucoes
         FROM aulas_virtuais WHERE turma_id = $1 ORDER BY data DESC, hora_inicio DESC NULLS LAST, id DESC`, [mat.turma_id]);
    res.json({ turma: mat.turma_nome, itens: r.rows });
  } catch (e) { console.error('Erro portal aulas-virtuais:', e); res.status(500).json({ erro: 'Erro ao carregar as aulas virtuais.' }); }
});

app.get('/publico/portal/aluno/:id/plataforma-desempenho', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const r = await pool.query(
      `SELECT modulo_key, atividade_idx, estacao, respostas
         FROM english_platform_progresso
        WHERE aluno_id = $1 AND estacao IN ('listening','vocab','check')
          AND respostas ? 'total' AND (respostas->>'total') ~ '^[0-9]+$'
        ORDER BY modulo_key, atividade_idx, estacao`, [alunoId]);
    const mapa = new Map();
    for (const row of r.rows) {
      const key = row.modulo_key + '#' + row.atividade_idx;
      if (!mapa.has(key)) mapa.set(key, { modulo_key: row.modulo_key, atividade_idx: Number(row.atividade_idx), acertos: 0, total: 0, erros: [] });
      const o = mapa.get(key), resp = row.respostas || {};
      o.acertos += Number(resp.acertos) || 0;
      o.total += Number(resp.total) || 0;
      const estNome = row.estacao === 'listening' ? 'Listening' : (row.estacao === 'vocab' ? 'Vocabulary' : 'Check');
      (Array.isArray(resp.erros) ? resp.erros : []).forEach(e => o.erros.push({ estacao: estNome, q: e.q, sua: e.sua, correta: e.correta }));
    }
    const atividades = [...mapa.values()].map(o => {
      const pct = o.total > 0 ? Math.min(100, Math.round(o.acertos / o.total * 100)) : null;
      return { modulo_key: o.modulo_key, atividade_idx: o.atividade_idx, acertos: o.acertos, total: o.total, pct, erros: o.erros };
    }).sort((a, b) => a.modulo_key.localeCompare(b.modulo_key) || a.atividade_idx - b.atividade_idx);
    let ac = 0, tot = 0; atividades.forEach(o => { ac += o.acertos; tot += o.total; });
    const pctGeral = tot > 0 ? Math.min(100, Math.round(ac / tot * 100)) : null;
    const geral = { acertos: ac, total: tot, pct: pctGeral, nota: pctGeral == null ? null : Math.min(10, Math.round(pctGeral) / 10) };
    res.json({ geral, atividades });
  } catch (e) { console.error('Erro plataforma-desempenho:', e); res.status(500).json({ erro: 'Erro ao carregar o desempenho na plataforma.' }); }
});

// ---------- Portal: Financeiro do aluno ----------
const SQL_FIN_ITENS = `
  SELECT cr.id, cr.descricao, cr.competencia, cr.vencimento,
         cr.status, cr.data_pagamento, cr.forma_pagamento, t.semestre,
         cr.valor_final AS valor_cobrado,
         COALESCE(cr.desconto_pontualidade, 0) AS desconto,
         COALESCE(cr.juros, 0) AS juros,
         CASE WHEN cr.status = 'paga'
              THEN COALESCE(cr.valor_recebido, cr.valor_final - COALESCE(cr.desconto_pontualidade,0) + COALESCE(cr.juros,0))
         END AS valor_pago,
         CASE WHEN cr.status = 'paga'
              THEN COALESCE(cr.valor_recebido, cr.valor_final - COALESCE(cr.desconto_pontualidade,0) + COALESCE(cr.juros,0))
              ELSE cr.valor_final
         END AS valor,
         CASE
           WHEN cr.status = 'paga' THEN 'pago'
           WHEN cr.vencimento < CURRENT_DATE THEN 'vencido'
           ELSE 'em_aberto'
         END AS situacao,
         CASE
           WHEN cr.descricao ILIKE 'Taxa de Matrícula%' THEN 'matricula'
           WHEN cr.descricao ILIKE 'Taxa da Plataforma%' THEN 'plataforma'
           WHEN cr.matricula_id IS NULL THEN 'avulso'
           ELSE 'mensalidade'
         END AS tipo
  FROM contas_receber cr
  LEFT JOIN matriculas m ON m.id = cr.matricula_id
  LEFT JOIN turmas t ON t.id = m.turma_id
  WHERE cr.aluno_id = $1 AND cr.status <> 'cancelada' AND (t.semestre = $2 OR cr.matricula_id IS NULL)
  ORDER BY cr.vencimento, cr.id`;

function resumoFinanceiro(itens) {
  const n = x => Number(x || 0);
  // 'valor' = o que foi realmente pago (nos quitados) ou o que está sendo cobrado (nos demais)
  const total = itens.reduce((s, i) => s + n(i.valor), 0);
  const pago = itens.filter(i => i.situacao === 'pago').reduce((s, i) => s + n(i.valor), 0);
  const vencido = itens.filter(i => i.situacao === 'vencido').reduce((s, i) => s + n(i.valor), 0);
  const aberto = itens.filter(i => i.situacao === 'em_aberto').reduce((s, i) => s + n(i.valor), 0);
  const pendentes = itens.filter(i => i.situacao !== 'pago').length;
  return { total, pago, aberto, vencido, pendentes, quitado: itens.length > 0 && pendentes === 0 };
}

app.get('/publico/portal/aluno/:id/financeiro', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    const vinc = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`, [req.responsavelId, alunoId]);
    if (!vinc.rows.length) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const sems = await pool.query(
      `SELECT DISTINCT t.semestre FROM matriculas m
       JOIN turmas t ON t.id = m.turma_id
       WHERE m.aluno_id = $1 AND t.semestre IS NOT NULL
       ORDER BY t.semestre DESC`, [alunoId]);
    const semestres = sems.rows.map(r => r.semestre);
    let semestre = (req.query.semestre || '').trim();
    if (!semestre) {
      const vig = await getConfig('semestre_vigente', null);
      semestre = (vig && semestres.includes(vig)) ? vig : (semestres[0] || null);
    }
    const r = await pool.query(SQL_FIN_ITENS, [alunoId, semestre]);
    res.json({ semestre, semestres, itens: r.rows, resumo: resumoFinanceiro(r.rows) });
  } catch (e) { console.error('Erro portal financeiro:', e); res.status(500).json({ erro: 'Erro ao carregar o financeiro.' }); }
});
// ---------- PIX manual: chave aleatória + comprovante ----------
app.get('/publico/portal/pix-chave', autenticarResponsavel, async (req, res) => {
  try {
    const chave = await getConfig('pix_chave_aleatoria', ''); const qr = await getConfig('pix_qr_imagem', '');
    const chaveV = await getConfig('pix_chave_vencida', ''); const qrV = await getConfig('pix_qr_vencida', '');
    res.json({ chave: chave || '', qr: qr || '', chave_vencida: chaveV || '', qr_vencida: qrV || '' });
  }
  catch (e) { console.error('Erro pix-chave:', e); res.status(500).json({ erro: 'Erro ao obter a chave PIX.' }); }
});
app.post('/publico/portal/aluno/:id/pix-comprovante', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    const vinc = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`, [req.responsavelId, alunoId]);
    if (!vinc.rows.length) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const b = req.body || {};
    let arq = String(b.arquivo_base64 || '');
    if (arq.slice(0, 5) === 'data:' && arq.indexOf(',') >= 0) arq = arq.slice(arq.indexOf(',') + 1);
    if (!arq) return res.status(400).json({ erro: 'Anexe o comprovante.' });
    if (arq.length > 11000000) return res.status(413).json({ erro: 'Arquivo muito grande (máx. aprox. 8 MB).' });
    const contaId = b.conta_id ? Number(b.conta_id) : null;
    const r = await pool.query(
      `INSERT INTO pix_comprovantes (conta_id, aluno_id, responsavel_id, descricao, valor, arquivo_base64, mime, nome_arquivo, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pendente') RETURNING id`,
      [contaId, alunoId, req.responsavelId, String(b.descricao || '').slice(0, 200), (b.valor != null ? Number(b.valor) : null), arq, String(b.mime || '').slice(0, 100), String(b.nome_arquivo || '').slice(0, 200)]);
    res.json({ ok: true, id: r.rows[0].id });
  } catch (e) { console.error('Erro pix-comprovante:', e); res.status(500).json({ erro: 'Erro ao enviar o comprovante.' }); }
});
app.get('/admin/pix-comprovantes', autenticar, somenteGestao, async (req, res) => {
  try {
    const status = (req.query.status || 'pendente');
    const r = await pool.query(
      `SELECT c.id, c.conta_id, c.descricao, c.valor, c.status, c.criado_em, c.mime, c.nome_arquivo, c.observacao,
              a.nome AS aluno, a.codigo AS aluno_codigo, resp.nome AS responsavel,
              cr.descricao AS conta_descricao, cr.vencimento AS conta_vencimento, cr.valor_final AS conta_valor, cr.status AS conta_status
         FROM pix_comprovantes c
         LEFT JOIN alunos a ON a.id = c.aluno_id
         LEFT JOIN responsaveis resp ON resp.id = c.responsavel_id
         LEFT JOIN contas_receber cr ON cr.id = c.conta_id
        WHERE ($1 = 'todos' OR c.status = $1)
        ORDER BY c.criado_em DESC LIMIT 300`, [status]);
    res.json({ itens: r.rows });
  } catch (e) { console.error('Erro listar comprovantes:', e); res.status(500).json({ erro: 'Erro ao listar os comprovantes.' }); }
});
app.get('/admin/pix-comprovantes/:id/arquivo', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`SELECT arquivo_base64, mime, nome_arquivo FROM pix_comprovantes WHERE id = $1`, [Number(req.params.id)]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Comprovante não encontrado.' });
    res.json({ base64: r.rows[0].arquivo_base64, mime: r.rows[0].mime || 'application/octet-stream', nome: r.rows[0].nome_arquivo || 'comprovante' });
  } catch (e) { console.error('Erro arquivo comprovante:', e); res.status(500).json({ erro: 'Erro ao obter o arquivo.' }); }
});
app.post('/admin/pix-comprovantes/:id/baixar', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    await client.query('BEGIN');
    const c = await client.query(`SELECT conta_id FROM pix_comprovantes WHERE id = $1 FOR UPDATE`, [id]);
    if (!c.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Comprovante não encontrado.' }); }
    let contaPaga = null;
    if (c.rows[0].conta_id) {
      // Mesmo critério da baixa manual: mensalidade paga até o vencimento ganha o desconto de pontualidade.
      // Data e pontualidade no fuso America/Fortaleza para não errar por 1 dia.
      const ct = await client.query(
        `SELECT id, descricao, valor_final,
                ((NOW() AT TIME ZONE 'America/Fortaleza')::date <= vencimento) AS pontual
           FROM contas_receber WHERE id = $1 AND status <> 'paga' FOR UPDATE`,
        [c.rows[0].conta_id]);
      if (ct.rows.length) {
        const conta = ct.rows[0];
        const valorFinal = Number(conta.valor_final);
        const ehMensalidade = String(conta.descricao || '').startsWith('Mensalidade');
        const descCfg = Number(await getConfig('desconto_pontualidade', 0)) || 0;
        const desconto = (ehMensalidade && conta.pontual) ? +Math.max(0, Math.min(descCfg, valorFinal)).toFixed(2) : 0;
        const valorRecebido = +Math.max(0, valorFinal - desconto).toFixed(2);
        await client.query(
          `UPDATE contas_receber SET status='paga', data_pagamento=(NOW() AT TIME ZONE 'America/Fortaleza')::date,
                  forma_pagamento='PIX', desconto_pontualidade=$2, valor_recebido=$3, recebido_por=$4 WHERE id=$1`,
          [conta.id, desconto, valorRecebido, req.usuario.id]);
        contaPaga = conta.id;
      }
    }
    await client.query(`UPDATE pix_comprovantes SET status='baixado', resolvido_em=NOW(), resolvido_por=$2 WHERE id=$1`, [id, req.usuario.id]);
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, conta_paga: contaPaga });
  } catch (e) { try { await client.query('ROLLBACK'); } catch (_) {} client.release(); console.error('Erro baixar comprovante:', e); res.status(500).json({ erro: 'Erro ao dar baixa.' }); }
});
app.post('/admin/pix-comprovantes/:id/recusar', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`UPDATE pix_comprovantes SET status='recusado', observacao=$2, resolvido_em=NOW(), resolvido_por=$3 WHERE id=$1 RETURNING id`,
      [Number(req.params.id), String((req.body && req.body.observacao) || '').slice(0, 300), req.usuario.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Comprovante não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro recusar comprovante:', e); res.status(500).json({ erro: 'Erro ao recusar.' }); }
});

app.post('/publico/portal/aluno/:id/relatorio-financeiro', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    const semestre = String(req.body.semestre || '').trim();
    if (!semestre) return res.status(400).json({ erro: 'Informe o semestre.' });
    const vinc = await pool.query(`SELECT 1 FROM aluno_responsavel WHERE responsavel_id = $1 AND aluno_id = $2`, [req.responsavelId, alunoId]);
    if (!vinc.rows.length) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const it = await pool.query(SQL_FIN_ITENS, [alunoId, semestre]);
    const itens = it.rows;
    if (!itens.length) return res.status(404).json({ erro: 'Não há lançamentos financeiros neste semestre.' });
    const resumo = resumoFinanceiro(itens);
    if (!resumo.quitado) {
      return res.status(409).json({
        erro: 'O relatório só pode ser emitido quando todos os pagamentos do semestre estiverem quitados.',
        pendentes: resumo.pendentes
      });
    }
    const dr = await pool.query(
      `SELECT a.nome, a.cpf, t.turno, n.nome AS nivel_nome
       FROM alunos a
       LEFT JOIN matriculas m ON m.aluno_id = a.id
       LEFT JOIN turmas t ON t.id = m.turma_id AND t.semestre = $2
       LEFT JOIN niveis n ON n.id = t.nivel_id
       WHERE a.id = $1
       ORDER BY (t.semestre = $2) DESC NULLS LAST
       LIMIT 1`, [alunoId, semestre]);
    const d = dr.rows[0];
    if (!d) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    const curso = 'Língua e Cultura Inglesa';
    let codigo, ok = false;
    for (let i = 0; i < 6 && !ok; i++) {
      codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(`SELECT 1 FROM declaracoes WHERE codigo = $1`, [codigo]);
      if (!ex.rows.length) ok = true;
    }
    const ins = await pool.query(
      `INSERT INTO declaracoes (codigo, tipo, aluno_id, aluno_nome, aluno_cpf, curso, modulo, turno, semestre, responsavel_id)
       VALUES ($1, 'financeiro', $2, $3, $4, $5, $6, $7, $8, $9) RETURNING codigo, emitida_em`,
      [codigo, alunoId, d.nome, d.cpf, curso, d.nivel_nome || null, d.turno || null, semestre, req.responsavelId]);
    res.status(201).json({
      codigo: ins.rows[0].codigo, emitida_em: ins.rows[0].emitida_em,
      aluno_nome: d.nome, aluno_cpf: d.cpf, curso, modulo: d.nivel_nome || null, turno: d.turno || null,
      semestre, itens, resumo
    });
  } catch (e) { console.error('Erro relatório financeiro:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório financeiro.' }); }
});

app.get('/publico/verificar/:codigo', async (req, res) => {
  try {
    const codigo = String(req.params.codigo || '').trim().toUpperCase();
    const r = await pool.query(
      `SELECT codigo, tipo, aluno_nome, aluno_cpf, curso, modulo, turno, semestre, modulos, total_semestres, carga_horaria, emitida_em FROM declaracoes WHERE codigo = $1`, [codigo]);
    if (!r.rows.length) {
      // Pode ser um termo de adesão ao serviço voluntário
      const ta = await pool.query(
        `SELECT codigo, nome, turnos, vigencia_inicio, vigencia_fim, aceito_em, aceito_por_nome
         FROM termos_adesao WHERE codigo = $1 AND status = 'aceito'`, [codigo]);
      if (ta.rows.length) {
        const w = ta.rows[0];
        const cpfW = null;
        return res.json({
          valido: true, codigo: w.codigo, tipo: 'termo', voluntario_nome: w.nome, turnos: w.turnos,
          vigencia_inicio: w.vigencia_inicio, vigencia_fim: w.vigencia_fim,
          representante: w.aceito_por_nome, emitida_em: w.aceito_em
        });
      }
      // Pode ser uma carteira estudantil
      const c = await pool.query(
        `SELECT codigo, aluno_nome, aluno_cpf, aluno_codigo, curso, modulo, turma_nome, turno, semestre, validade, emitida_em FROM carteiras WHERE codigo = $1`, [codigo]);
      if (c.rows.length) {
        const k = c.rows[0];
        const vencida = k.validade ? (new Date(k.validade) < new Date(new Date().toDateString())) : false;
        const cpfK = (k.aluno_cpf || '').replace(/\D/g, '');
        const cpfKMasc = cpfK.length === 11 ? `${cpfK.slice(0, 3)}.***.***-${cpfK.slice(9)}` : null;
        return res.json({
          valido: true, codigo: k.codigo, tipo: 'carteira', aluno_nome: k.aluno_nome, aluno_cpf: cpfKMasc, aluno_codigo: k.aluno_codigo,
          curso: k.curso, modulo: k.modulo, turma_nome: k.turma_nome, turno: k.turno, semestre: k.semestre,
          validade: k.validade, situacao: vencida ? 'expirada' : 'vigente', emitida_em: k.emitida_em
        });
      }
      // Pode ser a carteira do professor
      const cpr = await pool.query(
        `SELECT codigo, professor_nome, professor_cpf, professor_codigo, formacao, funcao, turnos, semestre, validade, emitida_em FROM carteiras_professor WHERE codigo = $1`, [codigo]);
      if (cpr.rows.length) {
        const k = cpr.rows[0];
        const vencida = k.validade ? (new Date(k.validade) < new Date(new Date().toDateString())) : false;
        const cpfK = (k.professor_cpf || '').replace(/\D/g, '');
        const cpfKMasc = cpfK.length === 11 ? `${cpfK.slice(0, 3)}.***.***-${cpfK.slice(9)}` : null;
        return res.json({
          valido: true, codigo: k.codigo, tipo: 'carteira_professor', professor_nome: k.professor_nome, professor_cpf: cpfKMasc,
          professor_codigo: k.professor_codigo, formacao: k.formacao, funcao: k.funcao, turnos: k.turnos, semestre: k.semestre,
          validade: k.validade, situacao: vencida ? 'expirada' : 'vigente', emitida_em: k.emitida_em
        });
      }
      // Pode ser a declaração de vínculo do professor
      const dpr = await pool.query(
        `SELECT codigo, professor_nome, professor_cpf, formacao, funcao, data_ingresso, turmas_resumo, turnos, semestre, vigencia_inicio, vigencia_fim, emitida_em FROM declaracoes_professor WHERE codigo = $1`, [codigo]);
      if (dpr.rows.length) {
        const k = dpr.rows[0];
        const cpfK = (k.professor_cpf || '').replace(/\D/g, '');
        const cpfKMasc = cpfK.length === 11 ? `${cpfK.slice(0, 3)}.***.***-${cpfK.slice(9)}` : null;
        return res.json({
          valido: true, codigo: k.codigo, tipo: 'vinculo_professor', professor_nome: k.professor_nome, professor_cpf: cpfKMasc,
          formacao: k.formacao, funcao: k.funcao, data_ingresso: k.data_ingresso, turnos: k.turnos, semestre: k.semestre,
          vigencia_inicio: k.vigencia_inicio, vigencia_fim: k.vigencia_fim, emitida_em: k.emitida_em
        });
      }
      // Pode ser um Recibo ou Termo de rematrícula ONLINE
      const ro = await pool.query(
        `SELECT codigo, tipo, referente, aluno_nome, aluno_cpf, responsavel_nome, curso, nivel, turma, turno, semestre, valor, forma, emitida_em
         FROM rematriculas_online WHERE codigo = $1`, [codigo]);
      if (ro.rows.length) {
        const k = ro.rows[0];
        const cpfK = (k.aluno_cpf || '').replace(/\D/g, '');
        const cpfKMasc = cpfK.length === 11 ? `${cpfK.slice(0, 3)}.***.***-${cpfK.slice(9)}` : null;
        const tipoPub = k.tipo === 'recibo' ? 'recibo_rematricula' : (k.tipo === 'recibo_conta' ? 'recibo_conta' : 'termo_rematricula');
        return res.json({
          valido: true, codigo: k.codigo, tipo: tipoPub, referente: k.referente,
          aluno_nome: k.aluno_nome, aluno_cpf: cpfKMasc, responsavel_nome: k.responsavel_nome,
          curso: k.curso, modulo: k.nivel, turma_nome: k.turma, turno: k.turno, semestre: k.semestre,
          valor: k.valor, forma: k.forma, emitida_em: k.emitida_em
        });
      }
      return res.status(404).json({ valido: false, erro: 'Documento não encontrado. Verifique o código.' });
    }
    const d = r.rows[0];
    const cpf = (d.aluno_cpf || '').replace(/\D/g, '');
    const cpfMasc = cpf.length === 11 ? `${cpf.slice(0, 3)}.***.***-${cpf.slice(9)}` : null;
    res.json({ valido: true, codigo: d.codigo, tipo: d.tipo, aluno_nome: d.aluno_nome, aluno_cpf: cpfMasc, curso: d.curso, modulo: d.modulo, turno: d.turno, semestre: d.semestre, modulos: d.modulos, total_semestres: d.total_semestres, carga_horaria: d.carga_horaria, emitida_em: d.emitida_em });
  } catch (e) { console.error('Erro verificar declaração:', e); res.status(500).json({ valido: false, erro: 'Erro ao verificar o documento.' }); }
});

// ============================================================
// CARTEIRA ESTUDANTIL — foto do aluno + emissão (Portal dos Pais)
// ============================================================
const FOTO_MIMES = ['image/jpeg', 'image/png', 'image/webp'];
const FOTO_MAX_BYTES = 2 * 1024 * 1024;

// A carteira vale enquanto o semestre letivo estiver em curso.
function fimDoSemestre(sem) {
  const m = String(sem || '').match(/^(\d{4})\.([12])$/);
  if (!m) return null;
  return m[2] === '1' ? `${m[1]}-06-30` : `${m[1]}-12-31`;
}

function fotoDoCorpo(body) {
  const mime = String((body && body.mime) || '').toLowerCase().trim();
  if (!FOTO_MIMES.includes(mime)) return { erro: 'Envie a foto em JPG, PNG ou WEBP.' };
  const base64 = String((body && body.base64) || '').replace(/^data:[^,]*,/, '').trim();
  if (!base64) return { erro: 'Nenhuma imagem foi recebida.' };
  if (!/^[A-Za-z0-9+/=\s]+$/.test(base64)) return { erro: 'Imagem inválida.' };
  const buf = Buffer.from(base64, 'base64');
  if (!buf.length) return { erro: 'Imagem inválida.' };
  if (buf.length > FOTO_MAX_BYTES) return { erro: 'A foto deve ter no máximo 2 MB.' };
  return { mime, buf };
}

// Envio da foto pelo responsável (uma foto por aluno; novo envio substitui a anterior)
app.post('/publico/portal/aluno/:id/foto', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const f = fotoDoCorpo(req.body);
    if (f.erro) return res.status(400).json({ erro: f.erro });
    await pool.query(
      `INSERT INTO aluno_fotos (aluno_id, mime, tamanho, conteudo, enviada_por, enviada_em)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (aluno_id) DO UPDATE
         SET mime = EXCLUDED.mime, tamanho = EXCLUDED.tamanho, conteudo = EXCLUDED.conteudo,
             enviada_por = EXCLUDED.enviada_por, enviada_em = NOW()`,
      [alunoId, f.mime, f.buf.length, f.buf, req.responsavelId]);
    res.status(201).json({ ok: true, tamanho: f.buf.length });
  } catch (e) { console.error('Erro enviar foto do aluno:', e); res.status(500).json({ erro: 'Erro ao enviar a foto.' }); }
});

app.delete('/publico/portal/aluno/:id/foto', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    await pool.query(`DELETE FROM aluno_fotos WHERE aluno_id = $1`, [alunoId]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro remover foto do aluno:', e); res.status(500).json({ erro: 'Erro ao remover a foto.' }); }
});

// A Gestão pode remover uma foto inadequada
app.delete('/admin/alunos/:id/foto', autenticar, somenteGestao, async (req, res) => {
  try {
    await pool.query(`DELETE FROM aluno_fotos WHERE aluno_id = $1`, [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro remover foto (gestão):', e); res.status(500).json({ erro: 'Erro ao remover a foto.' }); }
});

// Entrega da foto: só o responsável vinculado ou a gestão; nunca uma URL pública
app.get('/arquivos/aluno-foto/:id', async (req, res) => {
  try {
    const header = req.headers.authorization || '';
    const token = req.query.token || (header.startsWith('Bearer ') ? header.slice(7) : null);
    if (!token) return res.status(401).json({ erro: 'Token não fornecido.' });
    let dados;
    try { dados = jwt.verify(token, JWT_SECRET); } catch { return res.status(401).json({ erro: 'Token inválido ou expirado.' }); }
    const alunoId = Number(req.params.id);
    if (dados.perfil === 'responsavel') {
      if (!(await vinculoOk(dados.responsavel_id, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    } else if (!['master', 'secretaria'].includes(dados.perfil)) {
      return res.status(403).json({ erro: 'Acesso negado.' });
    }
    const r = await pool.query(`SELECT mime, conteudo FROM aluno_fotos WHERE aluno_id = $1`, [alunoId]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Foto não encontrada.' });
    res.setHeader('Content-Type', r.rows[0].mime);
    res.setHeader('Cache-Control', 'private, no-store');
    res.send(r.rows[0].conteudo);
  } catch (e) { console.error('Erro baixar foto do aluno:', e); res.status(500).json({ erro: 'Erro ao carregar a foto.' }); }
});

// Emissão da carteira: uma por aluno e semestre (reemitir devolve a mesma)
app.post('/publico/portal/aluno/:id/carteira', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const dr = await pool.query(
      `SELECT a.nome, a.cpf AS aluno_cpf, a.codigo AS aluno_codigo, t.nome AS turma_nome, t.turno, t.semestre,
              n.nome AS nivel_nome, c.nome AS curso_nome
       FROM alunos a
       LEFT JOIN matriculas m ON m.aluno_id = a.id AND m.status = 'ativa'
       LEFT JOIN turmas t ON t.id = m.turma_id
       LEFT JOIN niveis n ON n.id = t.nivel_id
       LEFT JOIN cursos c ON c.id = n.curso_id
       WHERE a.id = $1
       ORDER BY m.id DESC LIMIT 1`, [alunoId]);
    const d = dr.rows[0];
    if (!d) return res.status(404).json({ erro: 'Aluno não encontrado.' });
    if (!d.semestre) return res.status(400).json({ erro: 'A carteira só pode ser emitida com uma matrícula ativa. Procure a secretaria.' });

    const semestre = d.semestre;
    const validade = fimDoSemestre(semestre);
    const curso = d.curso_nome || 'Inglês';

    const existente = await pool.query(`SELECT codigo, emitida_em FROM carteiras WHERE aluno_id = $1 AND semestre = $2`, [alunoId, semestre]);
    let codigo, emitidaEm;
    if (existente.rows.length) {
      codigo = existente.rows[0].codigo;
      emitidaEm = existente.rows[0].emitida_em;
      await pool.query(
        `UPDATE carteiras SET aluno_nome = $1, aluno_cpf = $2, aluno_codigo = $3, curso = $4, modulo = $5, turma_nome = $6, turno = $7, validade = $8
         WHERE codigo = $9`,
        [d.nome, d.aluno_cpf, d.aluno_codigo, curso, d.nivel_nome || null, d.turma_nome || null, d.turno || null, validade, codigo]);
    } else {
      let ok = false;
      for (let i = 0; i < 6 && !ok; i++) {
        codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
        const ex = await pool.query(`SELECT 1 FROM declaracoes WHERE codigo = $1 UNION ALL SELECT 1 FROM carteiras WHERE codigo = $1`, [codigo]);
        if (!ex.rows.length) ok = true;
      }
      const ins = await pool.query(
        `INSERT INTO carteiras (codigo, aluno_id, aluno_nome, aluno_cpf, aluno_codigo, curso, modulo, turma_nome, turno, semestre, validade, emitida_por_responsavel)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING emitida_em`,
        [codigo, alunoId, d.nome, d.aluno_cpf, d.aluno_codigo, curso, d.nivel_nome || null, d.turma_nome || null, d.turno || null, semestre, validade, req.responsavelId]);
      emitidaEm = ins.rows[0].emitida_em;
    }

    const foto = await pool.query(`SELECT 1 FROM aluno_fotos WHERE aluno_id = $1`, [alunoId]);
    res.status(201).json({
      codigo, emitida_em: emitidaEm, aluno_nome: d.nome, aluno_cpf: d.aluno_cpf, aluno_codigo: d.aluno_codigo,
      curso, modulo: d.nivel_nome || null, turma_nome: d.turma_nome || null, turno: d.turno || null,
      semestre, validade, tem_foto: foto.rows.length > 0
    });
  } catch (e) { console.error('Erro emitir carteira:', e); res.status(500).json({ erro: 'Erro ao emitir a carteira.' }); }
});

// Situação da carteira e da foto, para montar a tela sem emitir nada
app.get('/publico/portal/aluno/:id/carteira', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!(await vinculoOk(req.responsavelId, alunoId))) return res.status(403).json({ erro: 'Acesso negado a este aluno.' });
    const foto = await pool.query(`SELECT tamanho, enviada_em FROM aluno_fotos WHERE aluno_id = $1`, [alunoId]);
    const mat = await matriculaAtivaDoAluno(alunoId);
    const cart = mat ? await pool.query(`SELECT codigo, emitida_em, validade FROM carteiras WHERE aluno_id = $1 AND semestre = $2`, [alunoId, mat.semestre]) : { rows: [] };
    res.json({
      tem_foto: foto.rows.length > 0,
      foto_enviada_em: foto.rows.length ? foto.rows[0].enviada_em : null,
      semestre: mat ? mat.semestre : null,
      emitida: cart.rows.length > 0,
      codigo: cart.rows.length ? cart.rows[0].codigo : null,
      validade: cart.rows.length ? cart.rows[0].validade : null
    });
  } catch (e) { console.error('Erro consultar carteira:', e); res.status(500).json({ erro: 'Erro ao carregar a carteira.' }); }
});

// ============================================================
// CALENDÁRIO ACADÊMICO
// ============================================================
const MESES_PT = ['Janeiro', 'Fevereiro', 'Março', 'Abril', 'Maio', 'Junho', 'Julho', 'Agosto', 'Setembro', 'Outubro', 'Novembro', 'Dezembro'];

// Agrupa os eventos por mês, na ordem do calendário
function calendarioPorMes(linhas) {
  const meses = [];
  for (const ev of linhas) {
    const d = new Date(ev.data);
    const chave = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
    let mes = meses.find(m => m.chave === chave);
    if (!mes) {
      mes = { chave, ano: d.getUTCFullYear(), mes: d.getUTCMonth() + 1, nome: MESES_PT[d.getUTCMonth()], eventos: [] };
      meses.push(mes);
    }
    mes.eventos.push({ id: ev.id, data: ev.data, dia: d.getUTCDate(), titulo: ev.titulo, detalhe: ev.detalhe, modalidade: ev.modalidade });
  }
  return meses;
}

async function montarCalendario(semestre) {
  const sem = semestre || await getConfig('semestre_vigente', '2026.2');
  const r = await pool.query(
    `SELECT id, data, titulo, detalhe, modalidade FROM calendario WHERE semestre = $1 ORDER BY data, id`, [sem]);
  const obs = await getConfig('calendario_observacao', '');
  return { semestre: sem, observacao: obs, meses: calendarioPorMes(r.rows) };
}

app.get('/calendario', autenticar, async (req, res) => {
  try { res.set('Cache-Control', 'no-store'); res.json(await montarCalendario(req.query.semestre)); }
  catch (e) { console.error('Erro GET calendario:', e); res.status(500).json({ erro: 'Erro ao carregar o calendário.' }); }
});

app.post('/calendario', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = (req.body.titulo || '').trim();
    const data = (req.body.data || '').trim();
    if (!titulo || !data) return res.status(400).json({ erro: 'Informe a data e o título do evento.' });
    const semestre = (req.body.semestre || '').trim() || await getConfig('semestre_vigente', '2026.2');
    const modalidade = ['Presencial', 'Online'].includes(req.body.modalidade) ? req.body.modalidade : 'Presencial';
    const r = await pool.query(
      `INSERT INTO calendario (semestre, data, titulo, detalhe, modalidade) VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (semestre, data, titulo) DO UPDATE SET detalhe = EXCLUDED.detalhe, modalidade = EXCLUDED.modalidade
       RETURNING id`,
      [semestre, data, titulo, (req.body.detalhe || '').trim() || null, modalidade]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST calendario:', e); res.status(500).json({ erro: 'Erro ao salvar o evento.' }); }
});

app.put('/calendario/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = (req.body.titulo || '').trim();
    const data = (req.body.data || '').trim();
    if (!titulo || !data) return res.status(400).json({ erro: 'Informe a data e o título do evento.' });
    const modalidade = ['Presencial', 'Online'].includes(req.body.modalidade) ? req.body.modalidade : 'Presencial';
    const r = await pool.query(
      `UPDATE calendario SET data = $1, titulo = $2, detalhe = $3, modalidade = $4 WHERE id = $5`,
      [data, titulo, (req.body.detalhe || '').trim() || null, modalidade, Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Evento não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro PUT calendario:', e); res.status(500).json({ erro: 'Erro ao alterar o evento.' }); }
});

app.delete('/calendario/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM calendario WHERE id = $1`, [Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Evento não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE calendario:', e); res.status(500).json({ erro: 'Erro ao excluir o evento.' }); }
});

// Portal dos Pais: leitura do calendário do semestre vigente
app.get('/publico/portal/calendario', autenticarResponsavel, async (req, res) => {
  try { res.set('Cache-Control', 'no-store'); res.json(await montarCalendario(req.query.semestre)); }
  catch (e) { console.error('Erro calendario portal:', e); res.status(500).json({ erro: 'Erro ao carregar o calendário.' }); }
});

// ============================================================
// CIRCULARES (comunicados internos)
// ============================================================
const DESTINOS_CIRCULAR = ['professores', 'responsaveis', 'todos'];

app.get('/circulares', autenticar, async (req, res) => {
  try {
    const gestao = ['master', 'secretaria'].includes(req.usuario.perfil);
    if (gestao) {
      const r = await pool.query(
        `SELECT c.*, (SELECT COUNT(*) FROM circular_leituras l WHERE l.circular_id = c.id) AS leituras
         FROM circulares c ORDER BY c.criada_em DESC`);
      return res.json(r.rows);
    }
    const r = await pool.query(
      `SELECT c.id, c.numero, c.titulo, c.corpo, c.destino, c.semestre, c.criada_em,
              (l.usuario_id IS NOT NULL) AS lida, l.lida_em
       FROM circulares c
       LEFT JOIN circular_leituras l ON l.circular_id = c.id AND l.usuario_id = $1
       WHERE c.publicada = TRUE AND c.destino IN ('professores', 'todos')
       ORDER BY c.criada_em DESC`, [req.usuario.id]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET circulares:', e); res.status(500).json({ erro: 'Erro ao listar as circulares.' }); }
});

app.post('/circulares', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = (req.body.titulo || '').trim();
    const corpo = (req.body.corpo || '').trim();
    if (!titulo || !corpo) return res.status(400).json({ erro: 'Informe o título e o texto da circular.' });
    const destino = DESTINOS_CIRCULAR.includes(req.body.destino) ? req.body.destino : 'professores';
    const semestre = (req.body.semestre || '').trim() || await getConfig('semestre_vigente', '2026.2');
    const seq = await pool.query(`SELECT COUNT(*)::int AS n FROM circulares WHERE semestre = $1`, [semestre]);
    const numero = String(seq.rows[0].n + 1).padStart(3, '0') + '/' + semestre;
    const r = await pool.query(
      `INSERT INTO circulares (numero, titulo, corpo, destino, semestre, publicada, criada_por)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, numero`,
      [numero, titulo, corpo, destino, semestre, req.body.publicada !== false, req.usuario.id]);
    res.status(201).json(r.rows[0]);
  } catch (e) { console.error('Erro POST circular:', e); res.status(500).json({ erro: 'Erro ao criar a circular.' }); }
});

app.put('/circulares/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const titulo = (req.body.titulo || '').trim();
    const corpo = (req.body.corpo || '').trim();
    if (!titulo || !corpo) return res.status(400).json({ erro: 'Informe o título e o texto da circular.' });
    const destino = DESTINOS_CIRCULAR.includes(req.body.destino) ? req.body.destino : 'professores';
    const r = await pool.query(
      `UPDATE circulares SET titulo = $1, corpo = $2, destino = $3, publicada = $4 WHERE id = $5`,
      [titulo, corpo, destino, req.body.publicada !== false, Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Circular não encontrada.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro PUT circular:', e); res.status(500).json({ erro: 'Erro ao alterar a circular.' }); }
});

app.delete('/circulares/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM circulares WHERE id = $1`, [Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Circular não encontrada.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE circular:', e); res.status(500).json({ erro: 'Erro ao excluir a circular.' }); }
});

// Confirmação de leitura pelo professor
app.post('/circulares/:id/lida', autenticar, async (req, res) => {
  try {
    await pool.query(
      `INSERT INTO circular_leituras (circular_id, usuario_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
      [Number(req.params.id), req.usuario.id]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro marcar circular lida:', e); res.status(500).json({ erro: 'Erro ao confirmar a leitura.' }); }
});

// Quem já leu — controle da Gestão
app.get('/circulares/:id/leituras', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT u.nome, u.perfil, l.lida_em FROM circular_leituras l
       JOIN usuarios u ON u.id = l.usuario_id WHERE l.circular_id = $1 ORDER BY l.lida_em`,
      [Number(req.params.id)]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET leituras:', e); res.status(500).json({ erro: 'Erro ao listar as leituras.' }); }
});

// ============================================================
// SISTEMA DE AVALIAÇÃO (composição da nota por bimestre)
// ============================================================
app.get('/avaliacao/modelo', autenticar, async (req, res) => {
  try { res.json(await getConfig('sistema_avaliacao', { bimestres: 2, nota_maxima: 10, etapas: { '1': [], '2': [] } })); }
  catch (e) { console.error('Erro GET modelo avaliacao:', e); res.status(500).json({ erro: 'Erro ao carregar o sistema de avaliação.' }); }
});

app.put('/avaliacao/modelo', autenticar, somenteGestao, async (req, res) => {
  try {
    const body = req.body || {};
    const etapas = {};
    for (const b of ['1', '2']) {
      const lista = Array.isArray(body.etapas && body.etapas[b]) ? body.etapas[b] : [];
      etapas[b] = lista
        .map(e => ({ nome: String(e.nome || '').trim(), peso: Number(e.peso) > 0 ? Number(e.peso) : 1 }))
        .filter(e => e.nome);
    }
    if (!etapas['1'].length && !etapas['2'].length) return res.status(400).json({ erro: 'Informe ao menos uma etapa.' });
    const modelo = {
      bimestres: 2,
      nota_maxima: Number(body.nota_maxima) > 0 ? Number(body.nota_maxima) : 10,
      etapas
    };
    await pool.query(
      `INSERT INTO configuracoes (chave, valor, descricao) VALUES ('sistema_avaliacao', $1, 'Composição da nota por bimestre (etapas e pesos) — base para as avaliações das turmas')
       ON CONFLICT (chave) DO UPDATE SET valor = EXCLUDED.valor`, [JSON.stringify(modelo)]);
    res.json(modelo);
  } catch (e) { console.error('Erro PUT modelo avaliacao:', e); res.status(500).json({ erro: 'Erro ao salvar o sistema de avaliação.' }); }
});

// Cria na turma as avaliações previstas para o bimestre, sem duplicar as já existentes
app.post('/professor/turmas/:id/avaliacoes/modelo', autenticar, somenteProfessor, async (req, res) => {
  try {
    if (!await podeTurma(req, req.params.id)) return res.status(403).json({ erro: 'Turma não vinculada ao seu cadastro.' });
    const bim = Number(req.body.bimestre);
    if (![1, 2].includes(bim)) return res.status(400).json({ erro: 'Informe o bimestre (1 ou 2).' });
    const modelo = await getConfig('sistema_avaliacao', null);
    const etapas = (modelo && modelo.etapas && modelo.etapas[String(bim)]) || [];
    if (!etapas.length) return res.status(400).json({ erro: 'O sistema de avaliação ainda não foi configurado pela Gestão.' });
    let criadas = 0;
    for (const et of etapas) {
      const ja = await pool.query(
        `SELECT 1 FROM avaliacoes WHERE turma_id = $1 AND nome = $2 AND bimestre IS NOT DISTINCT FROM $3`,
        [req.params.id, et.nome, bim]);
      if (ja.rows.length) continue;
      await pool.query(
        `INSERT INTO avaliacoes (turma_id, nome, peso, bimestre) VALUES ($1,$2,$3,$4)`,
        [req.params.id, et.nome, Number(et.peso) > 0 ? Number(et.peso) : 1, bim]);
      criadas++;
    }
    res.status(201).json({ criadas, total: etapas.length });
  } catch (e) { console.error('Erro aplicar modelo:', e); res.status(500).json({ erro: 'Erro ao criar as avaliações do bimestre.' }); }
});

// Aplica as etapas do modelo (sistema_avaliacao) de um bimestre a uma turma — sem duplicar.
async function aplicarModeloEtapasTurma(turmaId, etapas, bim) {
  let criadas = 0;
  for (const et of etapas) {
    if (!et || !et.nome) continue;
    const ja = await pool.query(
      `SELECT 1 FROM avaliacoes WHERE turma_id = $1 AND nome = $2 AND bimestre IS NOT DISTINCT FROM $3`,
      [turmaId, et.nome, bim]);
    if (ja.rows.length) continue;
    await pool.query(
      `INSERT INTO avaliacoes (turma_id, nome, peso, bimestre) VALUES ($1,$2,$3,$4)`,
      [turmaId, et.nome, Number(et.peso) > 0 ? Number(et.peso) : 1, bim]);
    criadas++;
  }
  return criadas;
}

// Gestão: gera as etapas do bimestre em uma turma (turma_id) ou em todas as turmas ativas.
app.post('/admin/avaliacoes/aplicar-modelo', autenticar, somenteGestao, async (req, res) => {
  try {
    const bim = Number(req.body.bimestre);
    if (![1, 2].includes(bim)) return res.status(400).json({ erro: 'Informe o bimestre (1 ou 2).' });
    const modelo = await getConfig('sistema_avaliacao', null);
    const etapas = (modelo && modelo.etapas && modelo.etapas[String(bim)]) || [];
    if (!etapas.length) return res.status(400).json({ erro: 'O sistema de avaliação ainda não foi configurado pela Gestão.' });
    let turmas;
    if (req.body.turma_id) {
      const tid = Number(req.body.turma_id);
      const t = await pool.query(`SELECT id FROM turmas WHERE id = $1`, [tid]);
      if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
      turmas = [tid];
    } else {
      const r = await pool.query(`SELECT id FROM turmas WHERE status <> 'encerrada' ORDER BY id`);
      turmas = r.rows.map(x => x.id);
    }
    let avaliacoes_criadas = 0, turmas_afetadas = 0;
    for (const tid of turmas) {
      const c = await aplicarModeloEtapasTurma(tid, etapas, bim);
      if (c > 0) { turmas_afetadas++; avaliacoes_criadas += c; }
    }
    res.json({ bimestre: bim, turmas_processadas: turmas.length, turmas_afetadas, avaliacoes_criadas, etapas: etapas.map(e => e.nome) });
  } catch (e) { console.error('Erro aplicar-modelo admin:', e); res.status(500).json({ erro: 'Erro ao gerar as etapas do bimestre.' }); }
});

// Gestão: cria a etapa de "2ª Chamada / Reposição" de um bimestre numa turma (não duplica).
// Essa etapa NÃO entra no divisor da média; ela carrega, por aluno, a nota da reposição e o sistema
// a aplica automaticamente sobre a nota zero/em branco ou a menor nota de prova abaixo de 7,0 (só se melhorar).
// O substitui_avaliacao_id aponta para uma prova do bimestre apenas como MARCADOR — o alvo real é por aluno.
app.post('/admin/turmas/:id/gerar-reposicao', autenticar, somenteGestao, async (req, res) => {
  try {
    const bim = Number(req.body.bimestre);
    if (![1, 2].includes(bim)) return res.status(400).json({ erro: 'Informe o bimestre (1 ou 2).' });
    const t = await pool.query(`SELECT id FROM turmas WHERE id = $1`, [req.params.id]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Turma não encontrada.' });
    // Já existe uma etapa de reposição neste bimestre?
    const ja = await pool.query(
      `SELECT id, nome FROM avaliacoes WHERE turma_id = $1 AND bimestre IS NOT DISTINCT FROM $2 AND substitui_avaliacao_id IS NOT NULL ORDER BY id LIMIT 1`,
      [req.params.id, bim]);
    if (ja.rows.length) return res.json({ criada: false, avaliacao_id: ja.rows[0].id, nome: ja.rows[0].nome, ja_existia: true });
    // Marcador: uma prova regular do bimestre (preferência) — exclui a Plataforma automática.
    const etps = await pool.query(
      `SELECT id, nome FROM avaliacoes WHERE turma_id = $1 AND bimestre IS NOT DISTINCT FROM $2 AND substitui_avaliacao_id IS NULL ORDER BY id`,
      [req.params.id, bim]);
    if (!etps.rows.length) return res.status(400).json({ erro: 'Gere primeiro as etapas do bimestre nesta turma.' });
    const prova = etps.rows.find(e => !ehEtapaPlataforma(e.nome)) || etps.rows[0];
    const ins = await pool.query(
      `INSERT INTO avaliacoes (turma_id, nome, peso, bimestre, substitui_avaliacao_id) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [req.params.id, '2ª Chamada / Reposição', 1, bim, prova.id]);
    res.json({ criada: true, avaliacao_id: ins.rows[0].id, nome: '2ª Chamada / Reposição', bimestre: bim });
  } catch (e) { console.error('Erro gerar reposição:', e); res.status(500).json({ erro: 'Erro ao gerar a etapa de reposição.' }); }
});

// ============================================================
// BACKUP DO BANCO DE DADOS
// ============================================================
const somenteMaster = exigirPerfil('master');

// Ordem topológica: tabelas-pai antes das filhas, para o restauro respeitar as chaves estrangeiras
async function tabelasEmOrdem() {
  const t = await pool.query(
    `SELECT table_name FROM information_schema.tables
     WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name`);
  const nomes = t.rows.map(r => r.table_name);
  const dep = await pool.query(
    `SELECT tc.table_name AS filho, ccu.table_name AS pai
     FROM information_schema.table_constraints tc
     JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name
     WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public'`);
  const pais = {};
  nomes.forEach(n => { pais[n] = new Set(); });
  for (const d of dep.rows) {
    // auto-referência não cria dependência entre tabelas
    if (d.filho !== d.pai && pais[d.filho] && nomes.includes(d.pai)) pais[d.filho].add(d.pai);
  }
  const ordem = [], visto = new Set();
  const visitar = (n, caminho) => {
    if (visto.has(n) || caminho.has(n)) return;   // ciclo: resolve na ordem alfabética
    caminho.add(n);
    for (const p of pais[n]) visitar(p, caminho);
    caminho.delete(n);
    visto.add(n); ordem.push(n);
  };
  nomes.forEach(n => visitar(n, new Set()));
  return ordem;
}

// Colunas BYTEA por tabela — são os anexos e as fotos, que pesam no arquivo
async function colunasBinarias() {
  const r = await pool.query(
    `SELECT table_name, column_name FROM information_schema.columns
     WHERE table_schema = 'public' AND data_type = 'bytea'`);
  const mapa = {};
  for (const c of r.rows) (mapa[c.table_name] = mapa[c.table_name] || []).push(c.column_name);
  return mapa;
}

app.get('/admin/backup/resumo', autenticar, somenteMaster, async (req, res) => {
  try {
    const ordem = await tabelasEmOrdem();
    const bin = await colunasBinarias();
    const tabelas = [];
    let totalLinhas = 0, totalBytes = 0;
    for (const nome of ordem) {
      const c = await pool.query(`SELECT COUNT(*)::int AS n FROM "${nome}"`);
      const s = await pool.query(`SELECT pg_total_relation_size($1)::bigint AS b`, [nome]);
      const bytes = Number(s.rows[0].b);
      totalLinhas += c.rows[0].n; totalBytes += bytes;
      tabelas.push({ tabela: nome, linhas: c.rows[0].n, bytes, tem_arquivos: !!bin[nome] });
    }
    res.json({ gerado_em: new Date().toISOString(), tabelas, total_linhas: totalLinhas, total_bytes: totalBytes });
  } catch (e) { console.error('Erro resumo backup:', e); res.status(500).json({ erro: 'Erro ao ler o resumo do banco.' }); }
});

// Backup completo em JSON. arquivos=1 inclui fotos e anexos (arquivo bem maior)
app.get('/admin/backup', autenticar, somenteMaster, async (req, res) => {
  try {
    const incluirArquivos = String(req.query.arquivos || '') === '1';
    const ordem = await tabelasEmOrdem();
    const bin = await colunasBinarias();
    const dump = {
      sistema: 'CEMIC — Sistema de Gestão Escolar',
      versao_backend: '3.35',
      gerado_em: new Date().toISOString(),
      gerado_por: req.usuario.id,
      inclui_arquivos: incluirArquivos,
      ordem,
      contagem: {},
      tabelas: {}
    };
    let arquivosOmitidos = 0;
    for (const nome of ordem) {
      const r = await pool.query(`SELECT * FROM "${nome}"`);
      const cols = bin[nome] || [];
      const linhas = r.rows.map(linha => {
        for (const col of cols) {
          if (linha[col] == null) continue;
          if (incluirArquivos) linha[col] = { __bytea: Buffer.from(linha[col]).toString('base64') };
          else { linha[col] = null; arquivosOmitidos++; }
        }
        return linha;
      });
      dump.tabelas[nome] = linhas;
      dump.contagem[nome] = linhas.length;
    }
    dump.arquivos_omitidos = arquivosOmitidos;
    const nomeArq = `cemic-backup-${new Date().toISOString().slice(0, 10)}${incluirArquivos ? '-com-arquivos' : ''}.json`;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${nomeArq}"`);
    res.setHeader('Cache-Control', 'private, no-store');
    console.log(`Backup gerado por usuário ${req.usuario.id} — arquivos: ${incluirArquivos}`);
    res.send(JSON.stringify(dump));
  } catch (e) { console.error('Erro backup:', e); res.status(500).json({ erro: 'Erro ao gerar o backup.' }); }
});

// Restauro. Por segurança só roda com confirmação explícita; substituir=true apaga o que existe.
app.post('/admin/backup/restaurar', express.json({ limit: '250mb' }), autenticar, somenteMaster, async (req, res) => {
  const cliente = await pool.connect();
  try {
    const body = req.body || {};
    if (body.confirmacao !== 'RESTAURAR') {
      return res.status(400).json({ erro: 'Envie confirmacao: "RESTAURAR" para executar o restauro.' });
    }
    const dump = body.backup;
    if (!dump || !dump.tabelas || !Array.isArray(dump.ordem)) {
      return res.status(400).json({ erro: 'Arquivo de backup inválido.' });
    }
    const substituir = body.substituir === true;
    const ordemBanco = await tabelasEmOrdem();
    const alvo = dump.ordem.filter(t => ordemBanco.includes(t));

    if (!substituir) {
      for (const t of alvo) {
        const c = await cliente.query(`SELECT 1 FROM "${t}" LIMIT 1`);
        if (c.rows.length) {
          return res.status(409).json({ erro: `A tabela "${t}" já tem dados. Para sobrescrever, envie substituir: true.` });
        }
      }
    }

    await cliente.query('BEGIN');
    if (substituir) {
      await cliente.query(`TRUNCATE ${alvo.map(t => `"${t}"`).join(', ')} RESTART IDENTITY CASCADE`);
    }
    const restaurado = {};
    for (const t of alvo) {
      const linhas = dump.tabelas[t] || [];
      for (const linha of linhas) {
        const cols = Object.keys(linha);
        if (!cols.length) continue;
        const vals = cols.map(k => {
          const v = linha[k];
          return (v && typeof v === 'object' && v.__bytea) ? Buffer.from(v.__bytea, 'base64') : v;
        });
        await cliente.query(
          `INSERT INTO "${t}" (${cols.map(c => `"${c}"`).join(',')})
           VALUES (${cols.map((_, i) => '$' + (i + 1)).join(',')}) ON CONFLICT DO NOTHING`, vals);
      }
      restaurado[t] = linhas.length;
      // realinha a sequência do id para os próximos cadastros não colidirem
      await cliente.query(
        `SELECT setval(pg_get_serial_sequence($1, 'id'), COALESCE((SELECT MAX(id) FROM "${t}"), 1))
         WHERE pg_get_serial_sequence($1, 'id') IS NOT NULL`, [t]);
    }
    await cliente.query('COMMIT');
    console.log(`Restauro concluído por usuário ${req.usuario.id} — substituir: ${substituir}`);
    res.json({ ok: true, substituir, tabelas: restaurado });
  } catch (e) {
    try { await cliente.query('ROLLBACK'); } catch (x) {}
    console.error('Erro restaurar backup:', e);
    res.status(500).json({ erro: 'Erro ao restaurar: ' + e.message + ' — nada foi alterado.' });
  } finally {
    cliente.release();
  }
});

// ============================================================
// TERMO DE ADESÃO AO SERVIÇO VOLUNTÁRIO (Portal do Professor)
// ============================================================
const TERMO_VIGENCIA = { inicio: '2026-08-01', fim: '2026-12-19' };
const TERMO_VALOR_HORA_PADRAO = 33.33;

// Matutino e vespertino ocorrem somente aos sábados; noturno em dias de semana.
function diasDoTurnoTermo(turno) {
  const t = (turno || '').toLowerCase();
  return (t.startsWith('matut') || t.startsWith('vesper')) ? 'sábados' : '';
}

async function dadosTermoProfessor(req) {
  const profId = escopoProfessor(req);
  if (profId === null || profId === -1) return null;
  const p = await pool.query(
    `SELECT id, nome, email, formacao, whatsapp, data_nascimento FROM professores WHERE id = $1`, [profId]);
  if (!p.rows.length) return null;
  const u = await pool.query(`SELECT cpf FROM usuarios WHERE id = $1`, [req.usuario.id]);
  const t = await pool.query(
    `SELECT nome, turno, horario, semestre FROM turmas
     WHERE professor_id = $1 AND status <> 'encerrada' ORDER BY turno, nome`, [profId]);
  const valorCfg = Number(await getConfig('valor_hora_aula', 0));
  return {
    professor: { ...p.rows[0], cpf: (u.rows[0] && u.rows[0].cpf) || null },
    turmas: t.rows,
    turnos: [...new Set(t.rows.map(x => x.turno).filter(Boolean))],
    vigencia: TERMO_VIGENCIA,
    valor_hora: valorCfg > 0 ? valorCfg : TERMO_VALOR_HORA_PADRAO
  };
}

// Situação do termo + dados pré-preenchidos para a adesão
app.get('/professor/termo', autenticar, somenteProfessor, async (req, res) => {
  try {
    const base = await dadosTermoProfessor(req);
    if (!base) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    const t = await pool.query(
      `SELECT * FROM termos_adesao WHERE professor_id = $1 AND vigencia_inicio = $2`,
      [base.professor.id, TERMO_VIGENCIA.inicio]);
    res.json({ ...base, termo: t.rows[0] || null });
  } catch (e) { console.error('Erro GET termo:', e); res.status(500).json({ erro: 'Erro ao carregar o termo.' }); }
});

// Adesão do professor: cria o termo pendente de aceite da instituição
app.post('/professor/termo', autenticar, somenteProfessor, async (req, res) => {
  try {
    const base = await dadosTermoProfessor(req);
    if (!base) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    if (!base.turmas.length) return res.status(400).json({ erro: 'Você ainda não tem turmas vinculadas neste semestre. Procure a coordenação.' });
    const ja = await pool.query(
      `SELECT id, status FROM termos_adesao WHERE professor_id = $1 AND vigencia_inicio = $2`,
      [base.professor.id, TERMO_VIGENCIA.inicio]);
    if (ja.rows.length) return res.status(409).json({ erro: 'Você já aderiu ao termo deste período.' });
    if (req.body.aceite !== true) return res.status(400).json({ erro: 'Confirme a leitura e o aceite do termo.' });

    const turnos = base.turnos.join(' e ') || null;
    const turmasResumo = base.turmas
      .map(t => {
        const dias = diasDoTurnoTermo(t.turno);
        return `${t.nome}${t.turno ? ' · ' + t.turno : ''}${t.horario ? ' · ' + t.horario : ''}${dias ? ' · ' + dias : ''}`;
      })
      .join(' | ');
    const r = await pool.query(
      `INSERT INTO termos_adesao
         (professor_id, usuario_id, nome, cpf, rg, data_nascimento, qualificacao, endereco, telefone, email,
          turmas_resumo, turnos, vigencia_inicio, vigencia_fim, valor_hora, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'pendente') RETURNING id, assinado_em`,
      [base.professor.id, req.usuario.id, base.professor.nome, base.professor.cpf,
       (req.body.rg || '').trim() || null, base.professor.data_nascimento,
       (req.body.qualificacao || '').trim() || base.professor.formacao || null,
       (req.body.endereco || '').trim() || null,
       (req.body.telefone || '').trim() || base.professor.whatsapp || null,
       base.professor.email || null,
       turmasResumo, turnos, TERMO_VIGENCIA.inicio, TERMO_VIGENCIA.fim, base.valor_hora]);
    res.status(201).json({ id: r.rows[0].id, status: 'pendente', assinado_em: r.rows[0].assinado_em });
  } catch (e) { console.error('Erro POST termo:', e); res.status(500).json({ erro: 'Erro ao registrar a adesão.' }); }
});

// Gestão: lista de termos (pendentes primeiro)
app.get('/admin/termos', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT t.*, p.nome AS professor_cadastro FROM termos_adesao t
       LEFT JOIN professores p ON p.id = t.professor_id
       ORDER BY (t.status = 'pendente') DESC, t.assinado_em DESC`);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET termos:', e); res.status(500).json({ erro: 'Erro ao listar os termos.' }); }
});

// Aceite da instituição: só o master, cujo nome completo passa a constar no termo
app.post('/admin/termos/:id/aceitar', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const t = await pool.query(`SELECT id, status FROM termos_adesao WHERE id = $1`, [Number(req.params.id)]);
    if (!t.rows.length) return res.status(404).json({ erro: 'Termo não encontrado.' });
    if (t.rows[0].status === 'aceito') return res.status(409).json({ erro: 'Este termo já foi aceito.' });
    let codigo = null;
    for (let i = 0; i < 6 && !codigo; i++) {
      const cand = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      const ex = await pool.query(
        `SELECT 1 FROM declaracoes WHERE codigo = $1
         UNION ALL SELECT 1 FROM carteiras WHERE codigo = $1
         UNION ALL SELECT 1 FROM termos_adesao WHERE codigo = $1`, [cand]);
      if (!ex.rows.length) codigo = cand;
    }
    const r = await pool.query(
      `UPDATE termos_adesao SET status = 'aceito', codigo = $1, aceito_em = NOW(), aceito_por = $2, aceito_por_nome = $3
       WHERE id = $4 RETURNING codigo, aceito_em, aceito_por_nome`,
      [codigo, req.usuario.id, req.usuario.nome, Number(req.params.id)]);
    console.log(`Termo ${req.params.id} aceito por ${req.usuario.nome}`);
    res.json(r.rows[0]);
  } catch (e) { console.error('Erro aceitar termo:', e); res.status(500).json({ erro: 'Erro ao aceitar o termo.' }); }
});

app.delete('/admin/termos/:id', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM termos_adesao WHERE id = $1`, [Number(req.params.id)]);
    if (!r.rowCount) return res.status(404).json({ erro: 'Termo não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE termo:', e); res.status(500).json({ erro: 'Erro ao excluir o termo.' }); }
});

// ============================================================
// DOCUMENTOS DO PROFESSOR — foto, carteira e declaração de vínculo
// ============================================================
// Reúne o cadastro do professor (referenciado pelo usuário logado), o CPF
// (do cadastro; na falta, o do usuário), as turmas ativas e o semestre.
async function dadosProfessorDoc(req) {
  const profId = escopoProfessor(req);
  if (profId === null || profId === -1) return null;
  const p = await pool.query(
    `SELECT id, nome, codigo, cpf, email, formacao, whatsapp, data_ingresso FROM professores WHERE id = $1`, [profId]);
  if (!p.rows.length) return null;
  const u = await pool.query(`SELECT cpf FROM usuarios WHERE id = $1`, [req.usuario.id]);
  const t = await pool.query(
    `SELECT nome, turno, horario, semestre FROM turmas
     WHERE professor_id = $1 AND status <> 'encerrada' ORDER BY turno, nome`, [profId]);
  const prof = p.rows[0];
  const cpf = (prof.cpf || (u.rows[0] && u.rows[0].cpf) || null);
  const turnos = [...new Set(t.rows.map(x => x.turno).filter(Boolean))];
  const semestre = (t.rows.find(x => x.semestre) || {}).semestre || null;
  return { professor: { ...prof, cpf }, turmas: t.rows, turnos, semestre };
}

// Código único verificável, checado contra todas as tabelas de documentos
async function codigoDocumentoUnico() {
  for (let i = 0; i < 8; i++) {
    const cand = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
    const ex = await pool.query(
      `SELECT 1 FROM declaracoes WHERE codigo = $1
       UNION ALL SELECT 1 FROM carteiras WHERE codigo = $1
       UNION ALL SELECT 1 FROM termos_adesao WHERE codigo = $1
       UNION ALL SELECT 1 FROM carteiras_professor WHERE codigo = $1
       UNION ALL SELECT 1 FROM declaracoes_professor WHERE codigo = $1`, [cand]);
    if (!ex.rows.length) return cand;
  }
  return null;
}

const PROF_FUNCAO = 'Professor(a) voluntário(a)';

// --- Foto do professor (enviada por ele mesmo; uma por professor) ---
app.post('/professor/foto', autenticar, somenteProfessor, async (req, res) => {
  try {
    const profId = escopoProfessor(req);
    if (profId === null || profId === -1) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    const f = fotoDoCorpo(req.body);
    if (f.erro) return res.status(400).json({ erro: f.erro });
    await pool.query(
      `INSERT INTO professor_fotos (professor_id, mime, tamanho, conteudo, enviada_em)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (professor_id) DO UPDATE
         SET mime = EXCLUDED.mime, tamanho = EXCLUDED.tamanho, conteudo = EXCLUDED.conteudo, enviada_em = NOW()`,
      [profId, f.mime, f.buf.length, f.buf]);
    res.status(201).json({ ok: true, tamanho: f.buf.length });
  } catch (e) { console.error('Erro enviar foto do professor:', e); res.status(500).json({ erro: 'Erro ao enviar a foto.' }); }
});

app.delete('/professor/foto', autenticar, somenteProfessor, async (req, res) => {
  try {
    const profId = escopoProfessor(req);
    if (profId === null || profId === -1) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    await pool.query(`DELETE FROM professor_fotos WHERE professor_id = $1`, [profId]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro remover foto do professor:', e); res.status(500).json({ erro: 'Erro ao remover a foto.' }); }
});

// A Gestão pode remover uma foto inadequada
app.delete('/admin/professores/:id/foto', autenticar, somenteGestao, async (req, res) => {
  try {
    await pool.query(`DELETE FROM professor_fotos WHERE professor_id = $1`, [Number(req.params.id)]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro remover foto do professor (gestão):', e); res.status(500).json({ erro: 'Erro ao remover a foto.' }); }
});

// Entrega autenticada da foto: o próprio professor ou a gestão; nunca URL pública
app.get('/arquivos/professor-foto/:id', async (req, res) => {
  try {
    const header = req.headers.authorization || '';
    const token = req.query.token || (header.startsWith('Bearer ') ? header.slice(7) : null);
    if (!token) return res.status(401).json({ erro: 'Token não fornecido.' });
    let dados;
    try { dados = jwt.verify(token, JWT_SECRET); } catch { return res.status(401).json({ erro: 'Token inválido ou expirado.' }); }
    const profId = Number(req.params.id);
    if (dados.perfil === 'professor') {
      if (Number(dados.referencia_id) !== profId) return res.status(403).json({ erro: 'Acesso negado.' });
    } else if (!['master', 'secretaria'].includes(dados.perfil)) {
      return res.status(403).json({ erro: 'Acesso negado.' });
    }
    const r = await pool.query(`SELECT mime, conteudo FROM professor_fotos WHERE professor_id = $1`, [profId]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Foto não encontrada.' });
    res.setHeader('Content-Type', r.rows[0].mime);
    res.setHeader('Cache-Control', 'private, no-store');
    res.send(r.rows[0].conteudo);
  } catch (e) { console.error('Erro baixar foto do professor:', e); res.status(500).json({ erro: 'Erro ao carregar a foto.' }); }
});

// Situação da carteira e da foto (monta a tela sem emitir nada)
app.get('/professor/carteira', autenticar, somenteProfessor, async (req, res) => {
  try {
    const base = await dadosProfessorDoc(req);
    if (!base) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    const foto = await pool.query(`SELECT tamanho, enviada_em FROM professor_fotos WHERE professor_id = $1`, [base.professor.id]);
    const cart = base.semestre
      ? await pool.query(`SELECT codigo, emitida_em, validade FROM carteiras_professor WHERE professor_id = $1 AND semestre = $2`, [base.professor.id, base.semestre])
      : { rows: [] };
    res.json({
      professor_id: base.professor.id,
      tem_foto: foto.rows.length > 0,
      foto_enviada_em: foto.rows.length ? foto.rows[0].enviada_em : null,
      semestre: base.semestre,
      emitida: cart.rows.length > 0,
      codigo: cart.rows.length ? cart.rows[0].codigo : null,
      validade: cart.rows.length ? cart.rows[0].validade : null
    });
  } catch (e) { console.error('Erro consultar carteira do professor:', e); res.status(500).json({ erro: 'Erro ao carregar a carteira.' }); }
});

// Emissão da carteira: uma por professor e semestre (reemitir devolve a mesma)
app.post('/professor/carteira', autenticar, somenteProfessor, async (req, res) => {
  try {
    const base = await dadosProfessorDoc(req);
    if (!base) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    if (!base.semestre) return res.status(400).json({ erro: 'A carteira é emitida quando você tem turma vinculada no semestre. Procure a coordenação.' });
    const semestre = base.semestre;
    const validade = fimDoSemestre(semestre);
    const turnos = base.turnos.join(' e ') || null;
    const P = base.professor;

    const existente = await pool.query(`SELECT codigo, emitida_em FROM carteiras_professor WHERE professor_id = $1 AND semestre = $2`, [P.id, semestre]);
    let codigo, emitidaEm;
    if (existente.rows.length) {
      codigo = existente.rows[0].codigo;
      emitidaEm = existente.rows[0].emitida_em;
      await pool.query(
        `UPDATE carteiras_professor SET professor_nome = $1, professor_cpf = $2, professor_codigo = $3, formacao = $4, funcao = $5, turnos = $6, validade = $7
         WHERE codigo = $8`,
        [P.nome, P.cpf, P.codigo || null, P.formacao || null, PROF_FUNCAO, turnos, validade, codigo]);
    } else {
      codigo = await codigoDocumentoUnico();
      if (!codigo) return res.status(500).json({ erro: 'Não foi possível gerar o código da carteira. Tente novamente.' });
      const ins = await pool.query(
        `INSERT INTO carteiras_professor (codigo, professor_id, professor_nome, professor_cpf, professor_codigo, formacao, funcao, turnos, semestre, validade)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING emitida_em`,
        [codigo, P.id, P.nome, P.cpf, P.codigo || null, P.formacao || null, PROF_FUNCAO, turnos, semestre, validade]);
      emitidaEm = ins.rows[0].emitida_em;
    }

    const foto = await pool.query(`SELECT 1 FROM professor_fotos WHERE professor_id = $1`, [P.id]);
    res.status(201).json({
      codigo, emitida_em: emitidaEm, professor_id: P.id, professor_nome: P.nome, professor_cpf: P.cpf, professor_codigo: P.codigo || null,
      formacao: P.formacao || null, funcao: PROF_FUNCAO, turnos, semestre, validade, tem_foto: foto.rows.length > 0
    });
  } catch (e) { console.error('Erro emitir carteira do professor:', e); res.status(500).json({ erro: 'Erro ao emitir a carteira.' }); }
});

// Emissão da declaração de vínculo (uma por professor e vigência; reemitir devolve a mesma)
app.post('/professor/declaracao-vinculo', autenticar, somenteProfessor, async (req, res) => {
  try {
    const base = await dadosProfessorDoc(req);
    if (!base) return res.status(403).json({ erro: 'Disponível apenas para usuários com perfil professor vinculado a um cadastro.' });
    const P = base.professor;
    const turmasResumo = base.turmas
      .map(t => `${t.nome}${t.turno ? ' · ' + t.turno : ''}${t.horario ? ' · ' + t.horario : ''}`)
      .join(' | ') || null;
    const turnos = base.turnos.join(' e ') || null;
    const semestre = base.semestre;

    const existente = await pool.query(
      `SELECT codigo, emitida_em FROM declaracoes_professor WHERE professor_id = $1 AND vigencia_inicio = $2`,
      [P.id, TERMO_VIGENCIA.inicio]);
    let codigo, emitidaEm;
    if (existente.rows.length) {
      codigo = existente.rows[0].codigo;
      emitidaEm = existente.rows[0].emitida_em;
      await pool.query(
        `UPDATE declaracoes_professor SET professor_nome = $1, professor_cpf = $2, formacao = $3, funcao = $4, data_ingresso = $5,
             turmas_resumo = $6, turnos = $7, semestre = $8, vigencia_fim = $9
         WHERE codigo = $10`,
        [P.nome, P.cpf, P.formacao || null, PROF_FUNCAO, P.data_ingresso || null, turmasResumo, turnos, semestre, TERMO_VIGENCIA.fim, codigo]);
    } else {
      codigo = await codigoDocumentoUnico();
      if (!codigo) return res.status(500).json({ erro: 'Não foi possível gerar o código da declaração. Tente novamente.' });
      const ins = await pool.query(
        `INSERT INTO declaracoes_professor
           (codigo, professor_id, professor_nome, professor_cpf, formacao, funcao, data_ingresso, turmas_resumo, turnos, semestre, vigencia_inicio, vigencia_fim)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING emitida_em`,
        [codigo, P.id, P.nome, P.cpf, P.formacao || null, PROF_FUNCAO, P.data_ingresso || null, turmasResumo, turnos, semestre, TERMO_VIGENCIA.inicio, TERMO_VIGENCIA.fim]);
      emitidaEm = ins.rows[0].emitida_em;
    }
    res.status(201).json({
      codigo, emitida_em: emitidaEm, professor_nome: P.nome, professor_cpf: P.cpf, formacao: P.formacao || null,
      funcao: PROF_FUNCAO, data_ingresso: P.data_ingresso || null, turmas_resumo: turmasResumo, turnos, semestre,
      vigencia_inicio: TERMO_VIGENCIA.inicio, vigencia_fim: TERMO_VIGENCIA.fim
    });
  } catch (e) { console.error('Erro emitir declaração de vínculo:', e); res.status(500).json({ erro: 'Erro ao emitir a declaração.' }); }
});

// ---------- Folha de professores (hora-aula) ----------
app.post('/admin/professor-horas', autenticar, somenteGestao, async (req, res) => {
  try {
    const professorId = Number(req.body.professor_id);
    const data = req.body.data;
    const horas = Number(req.body.horas);
    const valorHora = Number(req.body.valor_hora);
    const observacao = (req.body.observacao || '').trim() || null;
    if (!professorId) return res.status(400).json({ erro: 'Selecione o professor.' });
    if (!data) return res.status(400).json({ erro: 'Informe a data.' });
    if (!(horas > 0)) return res.status(400).json({ erro: 'Informe a quantidade de horas-aula.' });
    if (!(valorHora >= 0)) return res.status(400).json({ erro: 'Informe o valor da hora-aula.' });
    const p = await pool.query(`SELECT 1 FROM professores WHERE id = $1`, [professorId]);
    if (!p.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    const r = await pool.query(
      `INSERT INTO professor_horas (professor_id, data, horas, valor_hora, observacao)
       VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [professorId, data, horas, valorHora, observacao]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST professor-horas:', e); res.status(500).json({ erro: 'Erro ao lançar as horas-aula.' }); }
});

app.get('/admin/professor-horas', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = [], params = [];
    if (req.query.professor_id) { params.push(Number(req.query.professor_id)); cond.push(`ph.professor_id = $${params.length}`); }
    if (req.query.mes) { params.push(req.query.mes); cond.push(`to_char(ph.data, 'YYYY-MM') = $${params.length}`); }
    if (req.query.de && req.query.ate) {
      params.push(req.query.de); cond.push(`to_char(ph.data, 'YYYY-MM') >= $${params.length}`);
      params.push(req.query.ate); cond.push(`to_char(ph.data, 'YYYY-MM') <= $${params.length}`);
    }
    const where = cond.length ? 'WHERE ' + cond.join(' AND ') : '';
    const r = await pool.query(
      `SELECT ph.id, ph.professor_id, ph.data, ph.horas, ph.valor_hora, ph.observacao,
              (ph.horas * ph.valor_hora) AS total, p.nome AS professor_nome
       FROM professor_horas ph
       JOIN professores p ON p.id = ph.professor_id
       ${where}
       ORDER BY p.nome, ph.data`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET professor-horas:', e); res.status(500).json({ erro: 'Erro ao listar as horas-aula.' }); }
});

app.delete('/admin/professor-horas/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM professor_horas WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Lançamento não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE professor-horas:', e); res.status(500).json({ erro: 'Erro ao remover o lançamento.' }); }
});

// ---------- Pagamentos aos professores (baixas) ----------
app.post('/admin/professor-pagamentos', autenticar, somenteGestao, async (req, res) => {
  try {
    const professorId = Number(req.body.professor_id);
    const referencia = (req.body.referencia || '').trim();
    const dataPagamento = req.body.data_pagamento;
    const valor = Number(req.body.valor);
    const forma = (req.body.forma || '').trim() || null;
    const observacao = (req.body.observacao || '').trim() || null;
    if (!professorId) return res.status(400).json({ erro: 'Selecione o professor.' });
    if (!/^\d{4}-\d{2}$/.test(referencia)) return res.status(400).json({ erro: 'Mês de referência inválido.' });
    if (!dataPagamento) return res.status(400).json({ erro: 'Informe a data do pagamento.' });
    if (!(valor > 0)) return res.status(400).json({ erro: 'Informe o valor pago.' });
    const p = await pool.query(`SELECT 1 FROM professores WHERE id = $1`, [professorId]);
    if (!p.rows.length) return res.status(404).json({ erro: 'Professor não encontrado.' });
    const r = await pool.query(
      `INSERT INTO professor_pagamentos (professor_id, referencia, data_pagamento, valor, forma, observacao)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [professorId, referencia, dataPagamento, valor, forma, observacao]);
    res.status(201).json({ id: r.rows[0].id });
  } catch (e) { console.error('Erro POST professor-pagamentos:', e); res.status(500).json({ erro: 'Erro ao registrar o pagamento.' }); }
});

app.get('/admin/professor-pagamentos', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = [], params = [];
    if (req.query.professor_id) { params.push(Number(req.query.professor_id)); cond.push(`pg.professor_id = $${params.length}`); }
    if (req.query.mes) { params.push(req.query.mes); cond.push(`pg.referencia = $${params.length}`); }
    if (req.query.de && req.query.ate) {
      params.push(req.query.de); cond.push(`pg.referencia >= $${params.length}`);
      params.push(req.query.ate); cond.push(`pg.referencia <= $${params.length}`);
    }
    const where = cond.length ? 'WHERE ' + cond.join(' AND ') : '';
    const r = await pool.query(
      `SELECT pg.id, pg.professor_id, pg.referencia, pg.data_pagamento, pg.valor, pg.forma, pg.observacao,
              p.nome AS professor_nome
       FROM professor_pagamentos pg
       JOIN professores p ON p.id = pg.professor_id
       ${where}
       ORDER BY pg.data_pagamento, pg.id`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET professor-pagamentos:', e); res.status(500).json({ erro: 'Erro ao listar os pagamentos.' }); }
});

app.delete('/admin/professor-pagamentos/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const r = await pool.query(`DELETE FROM professor_pagamentos WHERE id = $1 RETURNING id`, [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ erro: 'Pagamento não encontrado.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro DELETE professor-pagamentos:', e); res.status(500).json({ erro: 'Erro ao remover o pagamento.' }); }
});

// Saldo consolidado do mês: devido (horas-aula) x pago (baixas)
app.get('/admin/professor-folha', autenticar, somenteGestao, async (req, res) => {
  try {
    const reMes = /^\d{4}-\d{2}$/;
    let de = req.query.de, ate = req.query.ate;
    if (req.query.mes) { de = req.query.mes; ate = req.query.mes; }
    if (!de || !ate || !reMes.test(de) || !reMes.test(ate)) {
      return res.status(400).json({ erro: 'Informe o mês (mes=AAAA-MM) ou o período (de=AAAA-MM&ate=AAAA-MM).' });
    }
    if (de > ate) { const t = de; de = ate; ate = t; }
    const r = await pool.query(
      `SELECT p.id AS professor_id, p.nome AS professor_nome,
              COALESCE(h.horas, 0) AS horas,
              COALESCE(h.devido, 0) AS devido,
              COALESCE(g.pago, 0) AS pago,
              COALESCE(h.devido, 0) - COALESCE(g.pago, 0) AS saldo
       FROM professores p
       LEFT JOIN (
         SELECT professor_id, SUM(horas) AS horas, SUM(horas * valor_hora) AS devido
         FROM professor_horas WHERE to_char(data, 'YYYY-MM') >= $1 AND to_char(data, 'YYYY-MM') <= $2 GROUP BY professor_id
       ) h ON h.professor_id = p.id
       LEFT JOIN (
         SELECT professor_id, SUM(valor) AS pago
         FROM professor_pagamentos WHERE referencia >= $1 AND referencia <= $2 GROUP BY professor_id
       ) g ON g.professor_id = p.id
       WHERE COALESCE(h.devido, 0) <> 0 OR COALESCE(g.pago, 0) <> 0
       ORDER BY p.nome`, [de, ate]);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET professor-folha:', e); res.status(500).json({ erro: 'Erro ao apurar a folha.' }); }
});

// ---------- Alteração de turma (transfere matrícula ativa sem cancelar) ----------
app.put('/admin/matriculas/:id/turma', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const matId = Number(req.params.id);
    const novaTurmaId = Number(req.body.turma_id);
    if (!novaTurmaId) { client.release(); return res.status(400).json({ erro: 'Selecione a turma de destino.' }); }

    await client.query('BEGIN');
    const mr = await client.query(`SELECT * FROM matriculas WHERE id = $1 FOR UPDATE`, [matId]);
    const mat = mr.rows[0];
    if (!mat) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Matrícula não encontrada.' }); }
    if (mat.status !== 'ativa') { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'Só é possível alterar a turma de uma matrícula ativa.' }); }
    if (mat.turma_id === novaTurmaId) { await client.query('ROLLBACK'); client.release(); return res.status(400).json({ erro: 'A turma de destino é a mesma da turma atual.' }); }

    const tr = await client.query(
      `SELECT t.*, n.nome AS nivel_nome, c.nome AS curso_nome
         FROM turmas t JOIN niveis n ON n.id = t.nivel_id JOIN cursos c ON c.id = n.curso_id
        WHERE t.id = $1 FOR UPDATE OF t`, [novaTurmaId]);
    const turma = tr.rows[0];
    if (!turma) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Turma de destino não encontrada.' }); }
    if (turma.status === 'encerrada') { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'A turma de destino está encerrada.' }); }

    const dup = await client.query(`SELECT 1 FROM matriculas WHERE aluno_id = $1 AND turma_id = $2 AND status IN ('ativa','trancada')`, [mat.aluno_id, novaTurmaId]);
    if (dup.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'O aluno já possui matrícula ativa nessa turma.' }); }

    const ocup = await client.query(`SELECT COUNT(*)::int AS n FROM matriculas WHERE turma_id = $1 AND status = 'ativa'`, [novaTurmaId]);
    if (ocup.rows[0].n >= turma.capacidade) { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'A turma de destino está lotada.' }); }

    // Curso/nível de origem (para saber se o valor da mensalidade muda de fato)
    const origem = (await client.query(
      `SELECT c.nome AS curso_nome, n.nome AS nivel_nome
         FROM turmas t JOIN niveis n ON n.id = t.nivel_id JOIN cursos c ON c.id = n.curso_id
        WHERE t.id = $1`, [mat.turma_id])).rows[0] || {};

    // Move a matrícula: MESMO matricula_id → as mensalidades já existentes acompanham a turma.
    // Nenhuma parcela nova é criada aqui, portanto não há como duplicar o financeiro.
    await client.query(`UPDATE matriculas SET turma_id = $1 WHERE id = $2`, [novaTurmaId, matId]);

    // Reconcilia SOMENTE as parcelas de mensalidade ainda em aberto (pendente/atrasada) para
    // refletir a turma de destino. Parcelas pagas/canceladas e taxas ficam intactas.
    const alvo = (turma.curso_nome + ' ' + turma.nivel_nome).trim();
    let parcelasAjustadas = 0, valorAtualizado = false;
    if ((origem.curso_nome || '') !== turma.curso_nome) {
      const tabela = (await getConfig('mensalidades', {})) || {};
      const novoValor = Number(tabela[turma.curso_nome] || 0);
      if (novoValor > 0) {
        const descAluno = Number(mat.desconto_aplicado || 0);
        const novoDesc = +Math.min(descAluno, novoValor).toFixed(2);
        const novoFinal = +(novoValor - novoDesc).toFixed(2);
        await client.query(`UPDATE matriculas SET valor_mensalidade = $1, desconto_aplicado = $2 WHERE id = $3`, [novoValor, novoDesc, matId]);
        const upd = await client.query(
          `UPDATE contas_receber
              SET valor_original = $1, desconto = $2, valor_final = $3,
                  descricao = 'Mensalidade ' || substring(competencia from 6 for 2) || '/' || substring(competencia from 1 for 4) || ' — ' || $4
            WHERE matricula_id = $5 AND status IN ('pendente','atrasada') AND descricao LIKE 'Mensalidade %'`,
          [novoValor, novoDesc, novoFinal, alvo, matId]);
        parcelasAjustadas = upd.rowCount; valorAtualizado = true;
      }
    }
    if (!valorAtualizado) {
      const upd = await client.query(
        `UPDATE contas_receber
            SET descricao = 'Mensalidade ' || substring(competencia from 6 for 2) || '/' || substring(competencia from 1 for 4) || ' — ' || $1
          WHERE matricula_id = $2 AND status IN ('pendente','atrasada') AND descricao LIKE 'Mensalidade %'`,
        [alvo, matId]);
      parcelasAjustadas = upd.rowCount;
    }

    await client.query('COMMIT'); client.release();
    res.json({ ok: true, turma_id: novaTurmaId, parcelas_ajustadas: parcelasAjustadas, valor_atualizado: valorAtualizado });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    client.release();
    console.error('Erro alterar turma:', e);
    res.status(500).json({ erro: 'Erro ao alterar a turma.' });
  }
});

// ---------- Relatório: pais cadastrados no Portal, por turma ----------
app.get('/admin/relatorios/pais-por-turma', autenticar, somenteGestao, async (req, res) => {
  try {
    const params = [];
    let filtroSem = '';
    if (req.query.semestre) { params.push(req.query.semestre); filtroSem = ` AND t.semestre = $${params.length}`; }
    if (req.query.turma_id) { params.push(Number(req.query.turma_id)); filtroSem += ` AND t.id = $${params.length}`; }
    const r = await pool.query(
      `SELECT t.id AS turma_id, t.nome AS turma_nome, t.turno, t.semestre,
              c.nome AS curso_nome, n.nome AS nivel_nome,
              a.id AS aluno_id, a.nome AS aluno_nome,
              r.nome AS responsavel_nome, r.cpf AS responsavel_cpf, r.whatsapp AS responsavel_whatsapp,
              ar.parentesco, (r.senha_hash IS NOT NULL) AS cadastrado
       FROM matriculas m
       JOIN alunos a ON a.id = m.aluno_id
       JOIN turmas t ON t.id = m.turma_id
       JOIN niveis n ON n.id = t.nivel_id
       JOIN cursos c ON c.id = n.curso_id
       LEFT JOIN aluno_responsavel ar ON ar.aluno_id = a.id
       LEFT JOIN responsaveis r ON r.id = ar.responsavel_id
       WHERE m.status = 'ativa'${filtroSem}
       ORDER BY t.nome, a.nome, r.nome`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro relatório pais por turma:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório.' }); }
});

app.get('/admin/relatorios/notificacao-cadastro', autenticar, somenteGestao, async (req, res) => {
  try {
    const turmaId = req.query.turma_id ? Number(req.query.turma_id) : null;
    const inst = (await getConfig('dados_instituicao', {})) || {};
    const r = await pool.query(
      `SELECT a.nome AS aluno_nome,
              t.nome AS turma_nome, t.turno, t.horario, t.semestre,
              n.nome AS nivel_nome, n.plataforma_modulo AS modulo_key, c.nome AS curso_nome,
              resp.nome AS responsavel_nome,
              (resp.senha_hash IS NOT NULL) AS portal_ok,
              (COALESCE(ep.status, 'nenhum') = 'autorizado') AS english_ok
         FROM matriculas m
         JOIN alunos a ON a.id = m.aluno_id
         JOIN turmas t ON t.id = m.turma_id
         JOIN niveis n ON n.id = t.nivel_id
         JOIN cursos c ON c.id = n.curso_id
         LEFT JOIN english_platform_acesso ep ON ep.aluno_id = a.id
         LEFT JOIN LATERAL (
           SELECT r2.nome, r2.senha_hash
             FROM aluno_responsavel ar JOIN responsaveis r2 ON r2.id = ar.responsavel_id
            WHERE ar.aluno_id = a.id
            ORDER BY ar.responsavel_financeiro DESC, ar.id
            LIMIT 1
         ) resp ON TRUE
        WHERE m.status = 'ativa'
          AND ($1::int IS NULL OR m.turma_id = $1)
          AND (resp.senha_hash IS NULL OR COALESCE(ep.status, 'nenhum') <> 'autorizado')
        ORDER BY t.nome, a.nome`, [turmaId]);
    res.json({
      instituicao: { nome: inst.nome || 'CEMIC — Centro Maranhense de Idiomas e Culturas', cnpj: inst.cnpj || '' },
      itens: r.rows
    });
  } catch (e) { console.error('Erro notificação de cadastro:', e); res.status(500).json({ erro: 'Erro ao gerar a notificação de cadastro.' }); }
});

app.get('/admin/pre-inscricoes', autenticar, somenteGestao, async (req, res) => {
  try {
    const cond = []; const params = [];
    if (req.query.status) { params.push(req.query.status); cond.push(`status = $${params.length}`); }
    if (req.query.tipo) { params.push(req.query.tipo); cond.push(`tipo = $${params.length}`); }
    const where = cond.length ? `WHERE ${cond.join(' AND ')}` : '';
    const r = await pool.query(`SELECT * FROM pre_inscricoes ${where} ORDER BY criado_em DESC`, params);
    res.json(r.rows);
  } catch (e) { console.error('Erro GET pre-inscricoes:', e); res.status(500).json({ erro: 'Erro ao listar pré-inscrições.' }); }
});

// ============================================================
// INTEGRAÇÃO PIX — BANCO INTER (Portal dos Pais)
// ============================================================
const INTER = {
  base: process.env.INTER_BASE_URL || 'https://cdpj.partners.bancointer.com.br',
  clientId: process.env.INTER_CLIENT_ID || '',
  clientSecret: process.env.INTER_CLIENT_SECRET || '',
  cert: (process.env.INTER_CERT || '').replace(/\\n/g, '\n'),
  key: (process.env.INTER_KEY || '').replace(/\\n/g, '\n'),
  chave: process.env.INTER_PIX_KEY || '',
  conta: process.env.INTER_CONTA_CORRENTE || ''
};
const INTER_SCOPES = 'cob.write cob.read pix.read webhook.write webhook.read';
function interConfigurado() {
  return !!(INTER.clientId && INTER.clientSecret && INTER.cert && INTER.key && INTER.chave);
}
let interAgent = null;
function getInterAgent() {
  if (!interAgent) interAgent = new https.Agent({ cert: INTER.cert, key: INTER.key, keepAlive: true });
  return interAgent;
}
function interHttp(method, pathname, { token, body, form } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(INTER.base + pathname);
    const payload = form ? new URLSearchParams(form).toString() : (body ? JSON.stringify(body) : null);
    const headers = {};
    if (form) headers['Content-Type'] = 'application/x-www-form-urlencoded';
    else if (body) headers['Content-Type'] = 'application/json';
    if (token) headers['Authorization'] = 'Bearer ' + token;
    if (INTER.conta) headers['x-conta-corrente'] = INTER.conta;
    if (payload) headers['Content-Length'] = Buffer.byteLength(payload);
    const r = https.request({ hostname: url.hostname, path: url.pathname + url.search, method, headers, agent: getInterAgent() }, (resp) => {
      let data = '';
      resp.on('data', c => data += c);
      resp.on('end', () => {
        let parsed; try { parsed = data ? JSON.parse(data) : {}; } catch { parsed = { raw: data }; }
        if (resp.statusCode >= 200 && resp.statusCode < 300) resolve(parsed);
        else reject(new Error(`Inter ${resp.statusCode}: ${JSON.stringify(parsed)}`));
      });
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}
let interTokenCache = { token: null, exp: 0 };
async function interToken() {
  const now = Date.now();
  if (interTokenCache.token && interTokenCache.exp > now + 30000) return interTokenCache.token;
  const r = await interHttp('POST', '/oauth/v2/token', { form: {
    client_id: INTER.clientId, client_secret: INTER.clientSecret,
    grant_type: 'client_credentials', scope: INTER_SCOPES
  }});
  interTokenCache = { token: r.access_token, exp: now + (Number(r.expires_in || 3600) * 1000) };
  return r.access_token;
}
async function interCriarCob(txid, valor, solicitacao) {
  const token = await interToken();
  return interHttp('PUT', `/pix/v2/cob/${txid}`, { token, body: {
    calendario: { expiracao: 3600 },
    valor: { original: Number(valor).toFixed(2) },
    chave: INTER.chave,
    solicitacaoPagador: String(solicitacao || '').slice(0, 140)
  }});
}
async function interConsultarCob(txid) {
  const token = await interToken();
  return interHttp('GET', `/pix/v2/cob/${txid}`, { token });
}
async function marcarPreInscricaoPaga(preId) {
  const r = await pool.query(
    `UPDATE pre_inscricoes SET status='pago', pago_em=NOW() WHERE id=$1 AND status='aguardando_pagamento' RETURNING id`,
    [preId]);
  return r.rows.length > 0;
}

// English Platform: cria/atualiza as solicitações de acesso (pendente) de todos os filhos do responsável.
async function criarSolicitacoesEP(responsavelId, valor, ref, executor) {
  const db = executor || pool; // permite rodar dentro de uma transação (item 1 da auditoria)
  const v = (valor != null && !isNaN(valor)) ? valor : null;
  const r = await db.query(
    `INSERT INTO english_platform_acesso (aluno_id, status, solicitado_por, pago_em, pagamento_ref, valor)
     SELECT ar.aluno_id, 'pendente', $1, NOW(), $2, $3
       FROM aluno_responsavel ar WHERE ar.responsavel_id = $1
     ON CONFLICT (aluno_id) DO UPDATE SET
       status = CASE WHEN english_platform_acesso.status = 'autorizado' THEN 'autorizado' ELSE 'pendente' END,
       solicitado_por = EXCLUDED.solicitado_por,
       pago_em = NOW(),
       pagamento_ref = COALESCE(EXCLUDED.pagamento_ref, english_platform_acesso.pagamento_ref),
       valor = COALESCE(EXCLUDED.valor, english_platform_acesso.valor),
       atualizado_em = NOW()`,
    [responsavelId, ref || null, v]);
  return r.rowCount;
}
// Janela de datas do semestre vigente (AAAA.S). Fallback pela data atual se o config vier
// malformado. Usada para NÃO quitar taxas de semestres anteriores (item 7 da auditoria).
function janelaSemestre(sem) {
  const m = /^(\d{4})\.([12])$/.exec(String(sem || '').trim());
  let ano, s;
  if (m) { ano = Number(m[1]); s = Number(m[2]); }
  else { const h = new Date(); ano = h.getFullYear(); s = (h.getMonth() + 1) <= 6 ? 1 : 2; }
  return s === 1 ? { ini: `${ano}-01-01`, fim: `${ano}-06-30` }
                 : { ini: `${ano}-07-01`, fim: `${ano}-12-31` };
}
// Baixa automática da Taxa da Plataforma Acadêmica no financeiro quando o PIX da English
// Platform é confirmado: quita as contas a receber abertas ('Taxa da Plataforma%') dos
// filhos do responsável que pagou. (v3.55)
async function darBaixaTaxaPlataforma(responsavelId, txid) {
  const _jan = janelaSemestre(await getConfig('semestre_vigente', '2026.2'));
  const r = await pool.query(
    `UPDATE contas_receber cr
        SET status = 'paga', data_pagamento = CURRENT_DATE, forma_pagamento = 'PIX',
            valor_recebido = cr.valor_final
      WHERE cr.status IN ('pendente','atrasada')
        AND cr.descricao ILIKE 'Taxa da Plataforma%'
        AND cr.vencimento BETWEEN $2 AND $3
        AND cr.aluno_id IN (SELECT ar.aluno_id FROM aluno_responsavel ar WHERE ar.responsavel_id = $1)`,
    [responsavelId, _jan.ini, _jan.fim]);
  if (r.rowCount) console.log(`Baixa automática: ${r.rowCount} Taxa(s) da Plataforma quitada(s) no financeiro (PIX ${txid}).`);
  return r.rowCount;
}
// Marca uma cobrança de credenciamento como paga e dispara as solicitações pendentes.
async function marcarPagamentoEPPago(txid) {
  // Marcação ATÔMICA (item 2 da auditoria): só um chamador — webhook OU polling — vence a corrida.
  // O UPDATE condicional garante que os efeitos colaterais rodem uma única vez.
  const cliente = await pool.connect();
  try {
    await cliente.query('BEGIN');
    // Trava a linha e confirma o pagamento apenas se ainda não estava CONCLUIDA.
    const upd = await cliente.query(
      `UPDATE english_platform_pagamentos
          SET status='CONCLUIDA', pago_em=NOW()
        WHERE txid=$1 AND status <> 'CONCLUIDA'
        RETURNING responsavel_id, valor`, [txid]);
    if (!upd.rows.length) {
      // Ou não existe, ou já estava CONCLUIDA (outro chamador venceu): nada a fazer.
      await cliente.query('ROLLBACK');
      const existe = await pool.query(`SELECT 1 FROM english_platform_pagamentos WHERE txid=$1`, [txid]);
      return existe.rows.length > 0;
    }
    const pg = upd.rows[0];
    // Item 1: criar as solicitações DENTRO da mesma transação. Se falhar, o COMMIT não acontece,
    // o status volta para ATIVA e o próximo webhook/polling reprocessa — o pai nunca some da fila.
    if (pg.responsavel_id) {
      await criarSolicitacoesEP(pg.responsavel_id, Number(pg.valor), 'PIX ' + txid, cliente);
    }
    await cliente.query('COMMIT');
    // A baixa financeira fica FORA da transação (não deve derrubar o credenciamento se falhar).
    if (pg.responsavel_id) {
      try { await darBaixaTaxaPlataforma(pg.responsavel_id, txid); }
      catch (e) { console.error('Falha na baixa automática da Taxa da Plataforma (txid ' + txid + '):', e.message); }
    }
    return true;
  } catch (e) {
    try { await cliente.query('ROLLBACK'); } catch (_) {}
    console.error('marcarPagamentoEPPago: rollback (txid ' + txid + '):', e.message);
    throw e; // deixa o webhook/polling tratar; o pagamento permanece ATIVA e será reprocessado
  } finally {
    cliente.release();
  }
}

// Gera (ou reaproveita) a cobrança PIX da taxa de uma pré-inscrição
app.post('/publico/pre-inscricao/:id/pix', limiterPublico, async (req, res) => {
  try {
    if (!interConfigurado()) return res.status(503).json({ erro: 'Pagamento via PIX ainda não está configurado.' });
    const q = await pool.query(`SELECT * FROM pre_inscricoes WHERE id = $1`, [req.params.id]);
    if (!q.rows.length) return res.status(404).json({ erro: 'Pré-inscrição não encontrada.' });
    const pre = q.rows[0];
    if (['pago', 'efetivada'].includes(pre.status)) return res.status(409).json({ erro: 'Esta inscrição já foi paga.' });
    const valor = Number(pre.valor_taxa);
    if (!(valor > 0)) return res.status(400).json({ erro: 'Valor da taxa inválido para cobrança.' });

    let txid = pre.mp_payment_id;
    let copiaCola = pre.pix_copia_cola;
    if (!txid || !copiaCola) {
      txid = crypto.randomBytes(16).toString('hex'); // 32 caracteres alfanuméricos
      const cob = await interCriarCob(txid, valor, `Taxa de matricula CEMIC ${pre.protocolo || ''}`.trim());
      copiaCola = cob.pixCopiaECola;
      await pool.query(`UPDATE pre_inscricoes SET mp_payment_id=$1, pix_copia_cola=$2 WHERE id=$3`, [txid, copiaCola, pre.id]);
    }
    res.json({ txid, copia_cola: copiaCola, valor, expiracao: 3600 });
  } catch (e) { console.error('Erro gerar PIX Inter:', e); res.status(500).json({ erro: 'Não foi possível gerar o PIX agora. Tente novamente.' }); }
});

// Consulta de status (polling) — confirma na API do Inter antes de marcar pago
app.get('/publico/pre-inscricao/:id/status', limiterPublico, async (req, res) => {
  try {
    const q = await pool.query(`SELECT id, protocolo, status, mp_payment_id FROM pre_inscricoes WHERE id = $1`, [req.params.id]);
    if (!q.rows.length) return res.status(404).json({ erro: 'Pré-inscrição não encontrada.' });
    const pre = q.rows[0];
    if (['pago', 'efetivada'].includes(pre.status)) return res.json({ status: 'pago', protocolo: pre.protocolo });
    if (interConfigurado() && pre.mp_payment_id) {
      try {
        const cob = await interConsultarCob(pre.mp_payment_id);
        if (cob && cob.status === 'CONCLUIDA') { await marcarPreInscricaoPaga(pre.id); return res.json({ status: 'pago', protocolo: pre.protocolo }); }
      } catch (e) { console.error('Status: erro consultar cob:', e.message); }
    }
    res.json({ status: pre.status });
  } catch (e) { console.error('Erro status pré-inscrição:', e); res.status(500).json({ erro: 'Erro ao consultar o status.' }); }
});

// Webhook do Inter (sem rate limit; responde 200 rápido e confirma por consulta)
app.post('/publico/pix/webhook', async (req, res) => {
  try {
    const corpo = req.body || {};
    const lista = Array.isArray(corpo) ? corpo : (Array.isArray(corpo.pix) ? corpo.pix : []);
    for (const p of lista) {
      const txid = p && p.txid;
      if (!txid) continue;
      // Pré-inscrição
      const q = await pool.query(`SELECT id, status FROM pre_inscricoes WHERE mp_payment_id = $1`, [txid]);
      if (q.rows.length && !['pago', 'efetivada'].includes(q.rows[0].status)) {
        try {
          const cob = await interConsultarCob(txid);
          if (cob && cob.status === 'CONCLUIDA') await marcarPreInscricaoPaga(q.rows[0].id);
        } catch (e) { console.error('Webhook: erro consultar cob:', e.message); }
      }
    }
  } catch (e) { console.error('Erro webhook Inter:', e); }
  res.status(200).json({ ok: true });
});

// ===== English Platform — credenciamento via PIX (Mercado Pago) =====
const MP = { token: process.env.MP_ACCESS_TOKEN || '', base: 'https://api.mercadopago.com' };
const BACKEND_URL = process.env.BACKEND_URL || 'https://cemic-gestao-backend-production.up.railway.app';
function mpConfigurado() { return !!MP.token; }
async function mpCriarPix(valor, descricao, idem, externalRef) {
  const r = await fetch(MP.base + '/v1/payments', {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + MP.token,
      'Content-Type': 'application/json',
      'X-Idempotency-Key': idem
    },
    body: JSON.stringify({
      transaction_amount: Number(valor),
      description: String(descricao || '').slice(0, 255),
      payment_method_id: 'pix',
      payer: { email: (process.env.MP_PAYER_EMAIL || 'credenciamento@cemic.com.br'), first_name: 'Responsável', last_name: 'CEMIC' },
      external_reference: externalRef || '',
      // Notifica o webhook por pagamento (funciona mesmo sem configurar no painel, e roteia certo
      // mesmo compartilhando a conta do Mercado Pago com o RedaCheck).
      notification_url: BACKEND_URL + '/publico/mp/webhook'
    })
  });
  const data = await r.json();
  if (!r.ok) { console.error('MP criar erro:', data); throw new Error((data && data.message) || 'Erro ao criar o PIX no Mercado Pago'); }
  return data;
}
async function mpConsultarPagamento(id) {
  const r = await fetch(MP.base + '/v1/payments/' + id, { headers: { 'Authorization': 'Bearer ' + MP.token } });
  const data = await r.json();
  if (!r.ok) { console.error('MP consultar erro:', data); throw new Error('Erro ao consultar o pagamento no Mercado Pago'); }
  return data;
}

// Cria (ou reaproveita) a cobrança PIX do credenciamento (R$35 × nº de filhos vinculados ao CPF)
app.post('/publico/portal/english-platform/pix', autenticarResponsavel, async (req, res) => {
  try {
    if (!mpConfigurado()) return res.status(503).json({ erro: 'Pagamento via PIX ainda não está configurado.' });
    const c = await pool.query(`SELECT COUNT(*)::int AS n FROM aluno_responsavel WHERE responsavel_id = $1`, [req.responsavelId]);
    const n = c.rows[0].n;
    if (!n) return res.status(400).json({ erro: 'Nenhum aluno vinculado a este CPF.' });
    const valorUnit = Number(await getConfig('valor_plataforma', 35)) || 35;
    const valor = valorUnit * n;
    // Reaproveita uma cobrança ATIVA de mesmo valor, para não gerar PIX duplicado
    const ex = await pool.query(
      `SELECT txid, copia_cola, valor FROM english_platform_pagamentos
        WHERE responsavel_id = $1 AND status = 'ATIVA' AND expira_em > NOW() + INTERVAL '2 minutes'
        ORDER BY criado_em DESC LIMIT 1`, [req.responsavelId]);
    if (ex.rows.length && ex.rows[0].copia_cola && Number(ex.rows[0].valor) === valor) {
      return res.json({ txid: ex.rows[0].txid, copia_cola: ex.rows[0].copia_cola, valor, alunos: n });
    }
    const idem = crypto.randomBytes(16).toString('hex');
    const pay = await mpCriarPix(valor, `Credenciamento English Platform CEMIC (${n} aluno${n > 1 ? 's' : ''})`, idem, 'ep|' + req.responsavelId);
    const pid = String(pay.id);
    const td = (pay.point_of_interaction && pay.point_of_interaction.transaction_data) || {};
    const copiaCola = td.qr_code || '';
    const qrB64 = td.qr_code_base64 || '';
    await pool.query(
      `INSERT INTO english_platform_pagamentos (txid, responsavel_id, valor, copia_cola, status, expira_em)
       VALUES ($1,$2,$3,$4,'ATIVA',$5)`, [pid, req.responsavelId, valor, copiaCola, pay.date_of_expiration || null]);
    res.json({ txid: pid, copia_cola: copiaCola, qr_base64: qrB64, valor, alunos: n });
  } catch (e) { console.error('Erro gerar PIX EP (MP):', e); res.status(500).json({ erro: 'Não foi possível gerar o PIX agora. Tente novamente.' }); }
});

// Status do pagamento (polling). Ao confirmar (approved), cria as solicitações pendentes.
app.get('/publico/portal/english-platform/pix/:txid/status', autenticarResponsavel, async (req, res) => {
  try {
    const txid = req.params.txid;
    const q = await pool.query(`SELECT status FROM english_platform_pagamentos WHERE txid = $1 AND responsavel_id = $2`, [txid, req.responsavelId]);
    if (!q.rows.length) return res.status(404).json({ erro: 'Cobrança não encontrada.' });
    if (q.rows[0].status === 'CONCLUIDA') return res.json({ status: 'CONCLUIDA' });
    if (mpConfigurado()) {
      try {
        const pay = await mpConsultarPagamento(txid);
        if (pay && pay.status === 'approved') { await marcarPagamentoEPPago(txid); return res.json({ status: 'CONCLUIDA' }); }
      } catch (e) { console.error('EP status MP:', e.message); }
    }
    res.json({ status: 'ATIVA' });
  } catch (e) { console.error('Erro status PIX EP (MP):', e); res.status(500).json({ erro: 'Erro ao consultar o status.' }); }
});

// Webhook do Mercado Pago. Confirma consultando o pagamento; valida a assinatura se MP_WEBHOOK_SECRET estiver definida.
app.post('/publico/mp/webhook', async (req, res) => {
  try {
    const q = req.query || {}, b = req.body || {};
    const id = q['data.id'] || q.id || (b.data && b.data.id) || b['data.id'];
    // Validação de assinatura (mesmo esquema do RedaCheck): manifest id;request-id;ts -> HMAC-SHA256
    const MP_SECRET = process.env.MP_WEBHOOK_SECRET;
    if (MP_SECRET) {
      const xSig = req.headers['x-signature'] || '';
      const xReqId = req.headers['x-request-id'] || '';
      const ts = (String(xSig).match(/ts=([^,]+)/) || [])[1] || '';
      const sigRec = (String(xSig).match(/v1=([a-f0-9]+)/) || [])[1] || '';
      // Item 5 da auditoria: com MP_WEBHOOK_SECRET configurado, exigir assinatura VÁLIDA.
      // Ausência/erro NÃO passa mais (antes, sem v1= a validação era pulada).
      const manifest = `id:${id};request-id:${xReqId};ts:${ts}`;
      const sigEsp = crypto.createHmac('sha256', MP_SECRET).update(manifest).digest('hex');
      let assinaturaOk = false;
      try { assinaturaOk = !!sigRec && crypto.timingSafeEqual(Buffer.from(sigRec, 'hex'), Buffer.from(sigEsp, 'hex')); }
      catch (_) { assinaturaOk = false; }
      if (!assinaturaOk) { console.warn('[webhook MP] Assinatura ausente ou inválida — ignorado'); return res.sendStatus(200); }
    }
    const tipo = q.type || q.topic || b.type || b.topic;
    const ehPagamento = tipo === 'payment' || (b.action && String(b.action).startsWith('payment'));
    if (id && ehPagamento && mpConfigurado()) {
      const ex = await pool.query(`SELECT txid FROM english_platform_pagamentos WHERE txid = $1 AND status <> 'CONCLUIDA'`, [String(id)]);
      if (ex.rows.length) {
        const pay = await mpConsultarPagamento(String(id));
        if (pay && pay.status === 'approved') await marcarPagamentoEPPago(String(id));
      }
      const exR = await pool.query(`SELECT txid FROM rematricula_pagamentos WHERE txid = $1 AND status <> 'CONCLUIDA'`, [String(id)]);
      if (exR.rows.length) {
        const payR = await mpConsultarPagamento(String(id));
        if (payR && payR.status === 'approved') await confirmarRematriculaPaga(String(id));
      }
    }
  } catch (e) { console.error('Erro webhook MP:', e); }
  res.status(200).json({ ok: true });
});

// Registro do webhook no Inter (operação única, feita pelo master)
app.post('/admin/inter/webhook', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    if (!interConfigurado()) return res.status(503).json({ erro: 'Inter não configurado.' });
    const url = String(req.body.url || '').trim();
    if (!/^https:\/\//.test(url)) return res.status(400).json({ erro: 'Informe a URL HTTPS do webhook.' });
    const token = await interToken();
    await interHttp('PUT', `/pix/v2/webhook/${encodeURIComponent(INTER.chave)}`, { token, body: { webhookUrl: url } });
    res.json({ mensagem: 'Webhook registrado no Inter.', url });
  } catch (e) { console.error('Erro registrar webhook Inter:', e); res.status(500).json({ erro: 'Erro ao registrar webhook: ' + e.message }); }
});


/* ================= REMATRÍCULA ONLINE 2027.1 ================= */
function remHoje(){ return new Date().toLocaleDateString('en-CA', { timeZone: 'America/Fortaleza' }); }
async function remConfig(){
  return {
    aberta: !!(await getConfig('rematricula_online_aberta', false)),
    datas: (await getConfig('rematricula_datas', [])) || [],
    corte: await getConfig('rematricula_data_corte', '2026-12-12'),
    semestre: await getConfig('rematricula_semestre', '2027.1'),
    taxa: Number(await getConfig('rematricula_taxa', 240)) || 240,
    taxaApos: Number(await getConfig('rematricula_taxa_apos', 270)) || 270,
    virada: await getConfig('rematricula_taxa_virada', '2027-01-09'),
    fiqueLigado: await getConfig('rematricula_fique_ligado_url', ''),
    fiqueLigadoTexto: await getConfig('rematricula_fique_ligado_texto', '')
  };
}
function remValorTaxa(cfg, hoje){ return (String(hoje) <= String(cfg.virada)) ? cfg.taxa : cfg.taxaApos; }
async function remQuitado(alunoId, corte){
  const r = await pool.query(
    `SELECT COUNT(*)::int c FROM contas_receber WHERE aluno_id=$1 AND status IN ('pendente','atrasada') AND vencimento <= $2`,
    [alunoId, corte]);
  return r.rows[0].c === 0;
}
async function remMatriculaOrigem(alunoId){
  const r = await pool.query(`SELECT id FROM matriculas WHERE aluno_id=$1 AND status='ativa' ORDER BY data_matricula DESC LIMIT 1`, [alunoId]);
  return r.rows.length ? r.rows[0].id : null;
}
async function remTurmaInfo(turmaId){
  const r = await pool.query(
    `SELECT t.id, t.nome AS turma_nome, t.turno, t.semestre, t.capacidade, c.nome AS curso_nome, n.nome AS nivel_nome
       FROM turmas t JOIN niveis n ON n.id=t.nivel_id JOIN cursos c ON c.id=n.curso_id WHERE t.id=$1`, [turmaId]);
  return r.rows[0] || null;
}
async function remGerarCodigo(client){
  for (let i=0;i<6;i++){
    const codigo = 'CEMIC-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
    const ex = await client.query(`SELECT 1 FROM rematriculas_online WHERE codigo=$1 UNION ALL SELECT 1 FROM declaracoes WHERE codigo=$1`, [codigo]);
    if (!ex.rows.length) return codigo;
  }
  return 'CEMIC-' + crypto.randomBytes(3).toString('hex').toUpperCase();
}
// Regras de modalidade (espelha a matrícula): bolsista integral e IEMA/Especial não pagam mensalidade nem taxa.
function remModalidade(modalidade){
  const bolsista = modalidade === 'bolsista';
  const isentoMensTaxa = modalidade === 'bolsista_iema' || modalidade === 'desconto_especial';
  return { bolsista, isentoMensTaxa,
    lancarMensalidades: !(bolsista || isentoMensTaxa),
    taxaIsenta: bolsista || isentoMensTaxa,
    lancarPlataforma: !bolsista };
}
// Monta o resumo de disponibilidade da rematrícula para um aluno
async function remStatusAluno(alunoId){
  const cfg = await remConfig();
  const hoje = remHoje();
  const linha = (await pool.query(`SELECT * FROM rematriculas_2027 WHERE aluno_id=$1 AND semestre=$2`, [alunoId, cfg.semestre])).rows[0] || null;
  const quitado = await remQuitado(alunoId, cfg.corte);
  const alunoMod = (await pool.query(`SELECT modalidade FROM alunos WHERE id=$1`, [alunoId])).rows[0] || {};
  const mod = remModalidade(alunoMod.modalidade);
  const manual = !!(linha && linha.autorizacao_manual);
  const temDestino = !!(linha && linha.turma_destino_id);
  const janelaData = (cfg.datas || []).includes(hoje);
  const jaEfetivada = !!(linha && linha.status === 'efetivada');
  let disponivel = false, motivo = '';
  if (jaEfetivada) { motivo = 'Rematrícula já efetivada.'; }
  else if (mod.taxaIsenta) { motivo = 'Aluno isento de taxa — a rematrícula é feita pela secretaria.'; }
  else if (!temDestino) { motivo = 'A turma de 2027.1 ainda não foi definida pela secretaria.'; }
  // Autorização manual da Gestão = matrícula antecipada: libera independentemente do interruptor
  // da janela, das datas previstas e da quitação (as datas servem apenas para a abertura automática).
  else if (manual) { disponivel = true; }
  else if (!cfg.aberta) { motivo = 'A rematrícula online não está aberta no momento.'; }
  else if (!janelaData) { motivo = 'Fora do período da rematrícula online. Procure a secretaria.'; }
  else if (!quitado) { motivo = 'Há parcelas em aberto até a data de corte. Regularize ou procure a secretaria.'; }
  else { disponivel = true; }
  let destino = null;
  if (temDestino) { const t = await remTurmaInfo(linha.turma_destino_id); if (t) destino = { turma: t.turma_nome, curso: t.curso_nome, nivel: t.nivel_nome, turno: t.turno, semestre: t.semestre }; }
  return { cfg, hoje, linha, quitado, manual, temDestino, janelaData, jaEfetivada, disponivel, motivo, destino,
           valor_taxa: mod.taxaIsenta ? 0 : remValorTaxa(cfg, hoje), isento: mod.taxaIsenta };
}

// EFETIVAÇÃO: cria matrícula 2027.1 + financeiro (5 mensalidades, Taxa da Plataforma, Taxa de Rematrícula paga) + recibo e termo.
async function efetivarRematricula(remId, opts){
  opts = opts || {};
  const forma = opts.forma || 'PIX';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Reivindica a linha (atômico): só efetiva se ainda pendente/pago.
    const cl = await client.query(
      `UPDATE rematriculas_2027 SET status='efetivada', efetivada_em=NOW()
         WHERE id=$1 AND status IN ('pendente','pago') RETURNING *`, [remId]);
    if (!cl.rows.length) {
      await client.query('ROLLBACK');
      const ex = (await pool.query(`SELECT * FROM rematriculas_2027 WHERE id=$1`, [remId])).rows[0];
      return ex || null; // já efetivada ou inexistente
    }
    const rem = cl.rows[0];
    const cfg = await remConfig();
    const anoBase = parseInt(String(rem.semestre || cfg.semestre).split('.')[0], 10) || 2027;
    const diaVenc = Math.min(Number(await getConfig('dia_vencimento', 10)) || 10, 28);
    const aluno = (await client.query(`SELECT * FROM alunos WHERE id=$1`, [rem.aluno_id])).rows[0];
    const turma = (await client.query(
      `SELECT t.id, t.nome AS turma_nome, t.turno, t.semestre, c.nome AS curso_nome, n.nome AS nivel_nome
         FROM turmas t JOIN niveis n ON n.id=t.nivel_id JOIN cursos c ON c.id=n.curso_id WHERE t.id=$1`, [rem.turma_destino_id])).rows[0];
    if (!aluno || !turma) { await client.query('ROLLBACK'); throw new Error('Aluno ou turma de destino não encontrados.'); }
    const mod = remModalidade(aluno.modalidade);

    // Matrícula nova (se ainda não existir ativa nessa turma)
    let matriculaId = rem.matricula_nova_id;
    const jaMat = (await client.query(`SELECT id FROM matriculas WHERE aluno_id=$1 AND turma_id=$2 AND status IN ('ativa','trancada')`, [aluno.id, turma.id])).rows[0];
    const tabela = (await getConfig('mensalidades', {})) || {};
    const valor = Number(tabela[turma.curso_nome] || 0);
    if (mod.lancarMensalidades && !(valor > 0)) { await client.query('ROLLBACK'); throw new Error('Defina o valor da mensalidade do curso ' + turma.curso_nome + ' em Configurações antes de efetivar a rematrícula.'); }
    const descontoAluno = Number(aluno.desconto_valor || 0);
    const vDesc = +Math.min(descontoAluno, valor).toFixed(2);
    const vFinal = +(valor - vDesc).toFixed(2);
    if (jaMat) { matriculaId = jaMat.id; }
    else {
      const mIns = await client.query(
        `INSERT INTO matriculas (aluno_id, turma_id, valor_mensalidade, desconto_aplicado) VALUES ($1,$2,$3,$4) RETURNING id`,
        [aluno.id, turma.id, valor, vDesc]);
      matriculaId = mIns.rows[0].id;
      // 5 mensalidades do 1º semestre (fev–jun), dia 10 — só para quem paga mensalidade
      if (mod.lancarMensalidades) for (const mes of [1,2,3,4,5]) {
        const venc = new Date(anoBase, mes, diaVenc);
        const comp = `${anoBase}-${String(mes+1).padStart(2,'0')}`;
        await client.query(
          `INSERT INTO contas_receber (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final, vencimento, status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pendente')`,
          [aluno.id, matriculaId, `Mensalidade ${String(mes+1).padStart(2,'0')}/${anoBase} — ${turma.curso_nome} ${turma.nivel_nome}`, comp, valor, vDesc, vFinal, venc]);
      }
      // Taxa da Plataforma Acadêmica — 05/02 (bolsista integral não paga)
      if (mod.lancarPlataforma) {
        const valorPlat = Number(await getConfig('valor_plataforma', 35)) || 35;
        const vencPlat = new Date(anoBase, 1, 5);
        await client.query(
          `INSERT INTO contas_receber (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final, vencimento, status)
           VALUES ($1,$2,$3,$4,$5,0,$5,$6,'pendente')`,
          [aluno.id, matriculaId, `Taxa da Plataforma Acadêmica — ${turma.curso_nome} ${turma.nivel_nome}`, `${anoBase}-02`, valorPlat, vencPlat]);
      }
    }

    // Taxa de Rematrícula — já PAGA (valor travado na criação do PIX / informado na efetivação manual)
    const valorTaxa = mod.taxaIsenta ? 0 : Number(opts.valorTaxaPago != null ? opts.valorTaxaPago : (rem.valor_taxa != null ? rem.valor_taxa : remValorTaxa(cfg, remHoje())));
    let taxaContaId = rem.taxa_conta_id;
    if (!taxaContaId && valorTaxa > 0) {
      const hojeD = new Date();
      const tIns = await client.query(
        `INSERT INTO contas_receber (aluno_id, matricula_id, descricao, competencia, valor_original, desconto, valor_final, vencimento, status, data_pagamento, forma_pagamento, recebido_por)
         VALUES ($1,$2,$3,$4,$5,0,$5,$6,'paga',$6,$7,$8) RETURNING id`,
        [aluno.id, matriculaId, `Taxa de Matrícula (Rematrícula ${rem.semestre}) — ${turma.curso_nome} ${turma.nivel_nome} (${turma.turma_nome})`,
         `${hojeD.getFullYear()}-${String(hojeD.getMonth()+1).padStart(2,'0')}`, valorTaxa, hojeD, forma, opts.usuarioId || null]);
      taxaContaId = tIns.rows[0].id;
    }

    // Responsável financeiro (para recibo/termo)
    const resp = (await client.query(
      `SELECT r.id, r.nome FROM aluno_responsavel ar JOIN responsaveis r ON r.id=ar.responsavel_id
        WHERE ar.aluno_id=$1 ORDER BY ar.responsavel_financeiro DESC NULLS LAST, ar.id ASC LIMIT 1`, [aluno.id])).rows[0] || null;

    // Emite Recibo e Termo online (verificáveis por QR), uma via cada
    async function emitirDoc(tipo, valorDoc, formaDoc){
      const codigo = await remGerarCodigo(client);
      await client.query(
        `INSERT INTO rematriculas_online (codigo, tipo, matricula_id, aluno_id, aluno_nome, aluno_cpf, responsavel_id, responsavel_nome,
            curso, nivel, turma, turno, semestre, valor, forma, emitida_por, referente)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'rematricula_online')`,
        [codigo, tipo, matriculaId, aluno.id, aluno.nome, aluno.cpf, resp?resp.id:null, resp?resp.nome:null,
         turma.curso_nome, turma.nivel_nome, turma.turma_nome, turma.turno, rem.semestre, valorDoc, formaDoc, opts.usuarioId || null]);
      return codigo;
    }
    const reciboCodigo = await emitirDoc('recibo', valorTaxa, forma);
    const termoCodigo  = await emitirDoc('termo', null, null);

    await client.query(
      `UPDATE rematriculas_2027 SET matricula_nova_id=$1, taxa_conta_id=$2, valor_taxa=$3, recibo_codigo=$4, termo_codigo=$5,
          pago_em=COALESCE(pago_em, NOW()) WHERE id=$6`,
      [matriculaId, taxaContaId, valorTaxa, reciboCodigo, termoCodigo, remId]);

    await client.query('COMMIT');
    return { ...rem, status:'efetivada', matricula_nova_id: matriculaId, taxa_conta_id: taxaContaId, valor_taxa: valorTaxa, recibo_codigo: reciboCodigo, termo_codigo: termoCodigo };
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch(_) {}
    console.error('efetivarRematricula erro (rem ' + remId + '):', e.message);
    throw e;
  } finally {
    client.release();
  }
}

// Confirma o PIX da rematrícula e efetiva (chamado pelo webhook e pelo polling de status)
async function confirmarRematriculaPaga(txid){
  const cliente = await pool.connect();
  let remId = null, valor = null;
  try {
    await cliente.query('BEGIN');
    const upd = await cliente.query(
      `UPDATE rematricula_pagamentos SET status='CONCLUIDA', pago_em=NOW() WHERE txid=$1 AND status <> 'CONCLUIDA' RETURNING rematricula_id, valor`, [txid]);
    if (!upd.rows.length) { await cliente.query('ROLLBACK'); cliente.release(); const ex = await pool.query(`SELECT 1 FROM rematricula_pagamentos WHERE txid=$1`, [txid]); return ex.rows.length>0; }
    remId = upd.rows[0].rematricula_id; valor = Number(upd.rows[0].valor);
    await cliente.query(`UPDATE rematriculas_2027 SET status='pago', pago_em=NOW() WHERE id=$1 AND status='pendente'`, [remId]);
    await cliente.query('COMMIT');
  } catch (e) {
    try { await cliente.query('ROLLBACK'); } catch(_) {}
    cliente.release();
    console.error('confirmarRematriculaPaga rollback (txid ' + txid + '):', e.message); throw e;
  }
  cliente.release();
  // Efetiva FORA da transação do pagamento (tem a sua própria); se falhar, a linha fica 'pago' e pode ser efetivada pela Gestão.
  try { await efetivarRematricula(remId, { forma:'PIX', valorTaxaPago: valor }); }
  catch (e) { console.error('Falha ao efetivar a rematrícula ' + remId + ' após o pagamento:', e.message); }
  return true;
}

// ---- Gestão ----
app.get('/admin/rematricula/veteranos', autenticar, somenteGestao, async (req, res) => {
  try {
    const cfg = await remConfig();
    const r = await pool.query(
      `SELECT a.id AS aluno_id, a.nome, a.codigo, a.cpf, t.id AS turma_atual_id, t.nome AS turma_atual, t.turno,
              rm.id AS rem_id, rm.turma_destino_id, rm.autorizacao_manual, rm.status, rm.aceite_termo
         FROM matriculas m
         JOIN alunos a ON a.id = m.aluno_id
         JOIN turmas t ON t.id = m.turma_id
         LEFT JOIN rematriculas_2027 rm ON rm.aluno_id = a.id AND rm.semestre = $1
        WHERE m.status = 'ativa' AND a.status = 'ativo'
        ORDER BY t.nome, a.nome`, [cfg.semestre]);
    const itens = [];
    for (const row of r.rows) {
      itens.push({ ...row, quitado: await remQuitado(row.aluno_id, cfg.corte) });
    }
    res.json({ semestre: cfg.semestre, corte: cfg.corte, itens });
  } catch (e) { console.error('Erro veteranos rematrícula:', e); res.status(500).json({ erro: 'Erro ao listar veteranos.' }); }
});

app.post('/admin/rematricula/destino', autenticar, somenteGestao, async (req, res) => {
  try {
    const alunoId = Number(req.body.aluno_id);
    const turmaDestino = req.body.turma_destino_id ? Number(req.body.turma_destino_id) : null;
    const manual = req.body.autorizacao_manual === true || req.body.autorizacao_manual === 'true';
    if (!alunoId) return res.status(400).json({ erro: 'Aluno não informado.' });
    const cfg = await remConfig();
    if (turmaDestino) { const t = await remTurmaInfo(turmaDestino); if (!t) return res.status(404).json({ erro: 'Turma de destino não encontrada.' }); }
    const origem = await remMatriculaOrigem(alunoId);
    const up = await pool.query(
      `INSERT INTO rematriculas_2027 (aluno_id, matricula_origem_id, semestre, turma_destino_id, autorizacao_manual, autorizado_por, autorizado_em)
       VALUES ($1,$2,$3,$4,$5, CASE WHEN $5 THEN $6::integer ELSE NULL END, CASE WHEN $5 THEN NOW() ELSE NULL END)
       ON CONFLICT (aluno_id, semestre) DO UPDATE
         SET turma_destino_id = EXCLUDED.turma_destino_id,
             autorizacao_manual = EXCLUDED.autorizacao_manual,
             autorizado_por = CASE WHEN EXCLUDED.autorizacao_manual THEN $6::integer ELSE rematriculas_2027.autorizado_por END,
             autorizado_em = CASE WHEN EXCLUDED.autorizacao_manual AND NOT rematriculas_2027.autorizacao_manual THEN NOW() ELSE rematriculas_2027.autorizado_em END,
             matricula_origem_id = COALESCE(rematriculas_2027.matricula_origem_id, EXCLUDED.matricula_origem_id)
       RETURNING *`,
      [alunoId, origem, cfg.semestre, turmaDestino, manual, req.usuario.id]);
    res.json({ ok: true, rematricula: up.rows[0] });
  } catch (e) { console.error('Erro definir destino rematrícula:', e); res.status(500).json({ erro: 'Erro ao salvar o destino.' }); }
});

app.post('/admin/rematricula/:id/efetivar', autenticar, somenteGestao, async (req, res) => {
  try {
    const rem = (await pool.query(`SELECT * FROM rematriculas_2027 WHERE id=$1`, [req.params.id])).rows[0];
    if (!rem) return res.status(404).json({ erro: 'Rematrícula não encontrada.' });
    if (rem.status === 'efetivada') return res.status(400).json({ erro: 'Rematrícula já efetivada.' });
    if (!rem.turma_destino_id) return res.status(400).json({ erro: 'Defina a turma de destino antes de efetivar.' });
    const forma = String(req.body.forma || 'Presencial').trim();
    const cfg = await remConfig();
    const valorTaxa = (req.body.valor != null && req.body.valor !== '') ? Number(req.body.valor) : remValorTaxa(cfg, remHoje());
    const out = await efetivarRematricula(Number(req.params.id), { forma, valorTaxaPago: valorTaxa, usuarioId: req.usuario.id });
    res.json({ ok: true, matricula_nova_id: out.matricula_nova_id, recibo_codigo: out.recibo_codigo, termo_codigo: out.termo_codigo });
  } catch (e) {
    console.error('Erro efetivar rematrícula (manual):', e);
    const code = /Defina|não encontrad|inválid|isento/i.test(e.message || '') ? 400 : 500;
    res.status(code).json({ erro: e.message || 'Erro ao efetivar a rematrícula.' });
  }
});

// ---- Portal dos Pais ----
app.get('/publico/portal/aluno/:id/rematricula', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const st = await remStatusAluno(alunoId);
    const linha = st.linha || {};
    res.json({
      disponivel: st.disponivel, motivo: st.motivo, status: linha.status || 'pendente',
      aceite_termo: !!linha.aceite_termo, destino: st.destino, valor_taxa: st.valor_taxa,
      janela: { datas: st.cfg.datas, hoje: st.hoje, aberta: st.cfg.aberta },
      mensalidades: { parcelas: 5, valor: Number(((await getConfig('mensalidades', {}))||{})[st.destino ? st.destino.curso : ''] || 0),
                      vencimentos: ['10/02','10/03','10/04','10/05','10/06'], desconto_pontualidade: Number(await getConfig('desconto_pontualidade', 30)) || 30 },
      plataforma: { valor: Number(await getConfig('valor_plataforma', 35)) || 35, vencimento: '05/02/' + (st.cfg.semestre.split('.')[0]) },
      jaEfetivada: st.jaEfetivada,
      documentos: st.jaEfetivada ? { recibo_codigo: linha.recibo_codigo, termo_codigo: linha.termo_codigo, fique_ligado_url: st.cfg.fiqueLigado, fique_ligado_texto: st.cfg.fiqueLigadoTexto, matricula_nova_id: linha.matricula_nova_id, valor_taxa: linha.valor_taxa, pago_em: linha.pago_em } : null
    });
  } catch (e) { console.error('Erro status rematrícula (portal):', e); res.status(500).json({ erro: 'Erro ao consultar a rematrícula.' }); }
});

app.post('/publico/portal/aluno/:id/rematricula/aceite', autenticarResponsavel, async (req, res) => {
  try {
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const st = await remStatusAluno(alunoId);
    if (!st.disponivel) return res.status(400).json({ erro: st.motivo || 'Rematrícula indisponível.' });
    await pool.query(`UPDATE rematriculas_2027 SET aceite_termo=TRUE, aceite_em=NOW() WHERE aluno_id=$1 AND semestre=$2`, [alunoId, st.cfg.semestre]);
    res.json({ ok: true });
  } catch (e) { console.error('Erro aceite rematrícula:', e); res.status(500).json({ erro: 'Erro ao registrar o aceite.' }); }
});

app.post('/publico/portal/aluno/:id/rematricula/pix', autenticarResponsavel, async (req, res) => {
  try {
    if (!mpConfigurado()) return res.status(503).json({ erro: 'Pagamento via PIX ainda não está configurado.' });
    const alunoId = Number(req.params.id);
    if (!await vinculoOk(req.responsavelId, alunoId)) return res.status(403).json({ erro: 'Aluno não vinculado a este responsável.' });
    const st = await remStatusAluno(alunoId);
    if (!st.disponivel) return res.status(400).json({ erro: st.motivo || 'Rematrícula indisponível.' });
    if (!st.linha || !st.linha.aceite_termo) return res.status(400).json({ erro: 'É necessário aceitar o Termo antes de pagar.' });
    const remId = st.linha.id;
    const valor = st.valor_taxa;
    // Trava o valor da taxa na linha
    await pool.query(`UPDATE rematriculas_2027 SET valor_taxa=$1 WHERE id=$2`, [valor, remId]);
    // Reaproveita cobrança ATIVA válida
    const ex = await pool.query(
      `SELECT txid, copia_cola, valor FROM rematricula_pagamentos
        WHERE rematricula_id=$1 AND status='ATIVA' AND expira_em > NOW() + INTERVAL '2 minutes' ORDER BY criado_em DESC LIMIT 1`, [remId]);
    if (ex.rows.length && ex.rows[0].copia_cola && Number(ex.rows[0].valor) === Number(valor)) {
      return res.json({ txid: ex.rows[0].txid, copia_cola: ex.rows[0].copia_cola, valor });
    }
    const idem = crypto.randomBytes(16).toString('hex');
    const pay = await mpCriarPix(valor, `Rematrícula ${st.cfg.semestre} CEMIC`, idem, 'rem|' + remId);
    const pid = String(pay.id);
    const td = (pay.point_of_interaction && pay.point_of_interaction.transaction_data) || {};
    await pool.query(
      `INSERT INTO rematricula_pagamentos (txid, rematricula_id, valor, copia_cola, status, expira_em) VALUES ($1,$2,$3,$4,'ATIVA',$5)`,
      [pid, remId, valor, td.qr_code || '', pay.date_of_expiration || null]);
    res.json({ txid: pid, copia_cola: td.qr_code || '', qr_base64: td.qr_code_base64 || '', valor });
  } catch (e) { console.error('Erro gerar PIX rematrícula:', e); res.status(500).json({ erro: 'Não foi possível gerar o PIX agora. Tente novamente.' }); }
});

app.get('/publico/portal/rematricula/pix/:txid/status', autenticarResponsavel, async (req, res) => {
  try {
    const txid = req.params.txid;
    const q = await pool.query(
      `SELECT rp.status, rm.aluno_id FROM rematricula_pagamentos rp JOIN rematriculas_2027 rm ON rm.id=rp.rematricula_id WHERE rp.txid=$1`, [txid]);
    if (!q.rows.length) return res.status(404).json({ erro: 'Cobrança não encontrada.' });
    if (!await vinculoOk(req.responsavelId, q.rows[0].aluno_id)) return res.status(403).json({ erro: 'Sem acesso a esta cobrança.' });
    if (q.rows[0].status === 'CONCLUIDA') return res.json({ status: 'CONCLUIDA' });
    if (mpConfigurado()) {
      try { const pay = await mpConsultarPagamento(txid); if (pay && pay.status === 'approved') { await confirmarRematriculaPaga(txid); return res.json({ status: 'CONCLUIDA' }); } }
      catch (e) { console.error('Rematrícula status MP:', e.message); }
    }
    res.json({ status: 'ATIVA' });
  } catch (e) { console.error('Erro status PIX rematrícula:', e); res.status(500).json({ erro: 'Erro ao consultar o status.' }); }
});


// ---- Gestão: gerar Turma 2027.1 a partir de uma turma de 2026.2 (lote) ----
app.post('/admin/turmas/:id/gerar-rematricula', autenticar, somenteGestao, async (req, res) => {
  const client = await pool.connect();
  try {
    const origem = (await client.query(`SELECT * FROM turmas WHERE id=$1`, [req.params.id])).rows[0];
    if (!origem) { return res.status(404).json({ erro: 'Turma de origem não encontrada.' }); }
    const cfg = await remConfig();
    const semestre = cfg.semestre;
    const nivelId = req.body.nivel_id ? Number(req.body.nivel_id) : origem.nivel_id;
    const nv = (await client.query(`SELECT id FROM niveis WHERE id=$1`, [nivelId])).rows[0];
    if (!nv) { return res.status(400).json({ erro: 'Nível de destino inválido.' }); }
    const nome = String(req.body.nome || '').trim() || (origem.nome + ' — ' + semestre);
    const turno = (String(req.body.turno || origem.turno || '').trim()) || null;
    const capacidade = Number(req.body.capacidade) || origem.capacidade || 15;
    const plataformaModulo = (req.body.plataforma_modulo !== undefined)
      ? (String(req.body.plataforma_modulo || '').trim() || null)
      : (origem.plataforma_modulo || null);

    await client.query('BEGIN');
    let destino = (await client.query(`SELECT * FROM turmas WHERE gerada_de_turma_id=$1 AND semestre=$2`, [origem.id, semestre])).rows[0];
    if (destino) {
      await client.query(`UPDATE turmas SET nivel_id=$1, nome=$2, turno=$3, capacidade=$4, plataforma_modulo=$5 WHERE id=$6`,
        [nivelId, nome, turno, capacidade, plataformaModulo, destino.id]);
    } else {
      const ins = await client.query(
        `INSERT INTO turmas (nivel_id, nome, semestre, turno, capacidade, status, plataforma_modulo, gerada_de_turma_id)
         VALUES ($1,$2,$3,$4,$5,'em_formacao',$6,$7) RETURNING *`,
        [nivelId, nome, semestre, turno, capacidade, plataformaModulo, origem.id]);
      destino = ins.rows[0];
    }
    const ativos = (await client.query(
      `SELECT m.aluno_id, m.id AS matricula_id FROM matriculas m WHERE m.turma_id=$1 AND m.status='ativa'`, [origem.id])).rows;
    let lancados = 0;
    for (const al of ativos) {
      const up = await client.query(
        `INSERT INTO rematriculas_2027 (aluno_id, matricula_origem_id, semestre, turma_destino_id, status)
         VALUES ($1,$2,$3,$4,'pendente')
         ON CONFLICT (aluno_id, semestre) DO UPDATE
           SET turma_destino_id = EXCLUDED.turma_destino_id,
               matricula_origem_id = COALESCE(rematriculas_2027.matricula_origem_id, EXCLUDED.matricula_origem_id)
           WHERE rematriculas_2027.status <> 'efetivada'
         RETURNING id`, [al.aluno_id, al.matricula_id, semestre, destino.id]);
      if (up.rows.length) lancados++;
    }
    await client.query('COMMIT');
    res.status(201).json({ turma_destino: { id: destino.id, nome, semestre, turno, nivel_id: nivelId }, pre_rematriculados: lancados, alunos_na_origem: ativos.length });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('Erro gerar turma 2027.1:', e);
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe uma turma com esse nome em 2027.1. Escolha outro nome.' });
    res.status(500).json({ erro: 'Erro ao gerar a turma 2027.1.' });
  } finally { client.release(); }
});

// Lista as turmas 2027.1 já geradas, com contadores (pré-rematriculados × efetivados)
app.get('/admin/rematricula/turmas-geradas', autenticar, somenteGestao, async (req, res) => {
  try {
    const cfg = await remConfig();
    const r = await pool.query(
      `SELECT t.id, t.nome, t.turno, t.semestre, t.gerada_de_turma_id, t.nivel_id, t.plataforma_modulo,
              c.nome AS curso_nome, n.nome AS nivel_nome,
              og.nome AS origem_nome,
              COUNT(rm.id)::int AS total,
              COUNT(rm.id) FILTER (WHERE rm.status='efetivada')::int AS efetivados
         FROM turmas t
         JOIN niveis n ON n.id=t.nivel_id JOIN cursos c ON c.id=n.curso_id
         LEFT JOIN turmas og ON og.id=t.gerada_de_turma_id
         LEFT JOIN rematriculas_2027 rm ON rm.turma_destino_id=t.id AND rm.semestre=$1
        WHERE t.semestre=$1
        GROUP BY t.id, c.nome, n.nome, og.nome
        ORDER BY t.nome`, [cfg.semestre]);
    res.json({ semestre: cfg.semestre, turmas: r.rows });
  } catch (e) { console.error('Erro turmas geradas:', e); res.status(500).json({ erro: 'Erro ao listar turmas 2027.1.' }); }
});

// Gestão: CORRIGIR uma turma 2027.1 já gerada — altera apenas nome, nível e módulo da plataforma.
// NÃO regera as pré-rematrículas (diferente de gerar-rematricula); o turno é herdado e não muda aqui.
app.post('/admin/turmas/:id/editar-destino-rematricula', autenticar, somenteGestao, async (req, res) => {
  try {
    const cfg = await remConfig();
    const destino = (await pool.query(`SELECT * FROM turmas WHERE id=$1`, [req.params.id])).rows[0];
    if (!destino) return res.status(404).json({ erro: 'Turma 2027.1 não encontrada.' });
    if (destino.semestre !== cfg.semestre || !destino.gerada_de_turma_id) return res.status(400).json({ erro: 'Esta turma não é uma turma de rematrícula gerada.' });
    const nome = String(req.body.nome || '').trim();
    if (!nome) return res.status(400).json({ erro: 'Informe o nome da turma.' });
    const nivelId = req.body.nivel_id ? Number(req.body.nivel_id) : destino.nivel_id;
    const nv = (await pool.query(`SELECT id FROM niveis WHERE id=$1`, [nivelId])).rows[0];
    if (!nv) return res.status(400).json({ erro: 'Nível de destino inválido.' });
    const plataformaModulo = (req.body.plataforma_modulo !== undefined)
      ? (String(req.body.plataforma_modulo || '').trim() || null)
      : destino.plataforma_modulo;
    await pool.query(`UPDATE turmas SET nome=$1, nivel_id=$2, plataforma_modulo=$3 WHERE id=$4`, [nome, nivelId, plataformaModulo, destino.id]);
    res.json({ ok: true, turma_destino: { id: destino.id, nome, nivel_id: nivelId, plataforma_modulo: plataformaModulo } });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ erro: 'Já existe uma turma com esse nome em 2027.1. Escolha outro nome.' });
    console.error('Erro editar destino rematrícula:', e);
    res.status(500).json({ erro: 'Erro ao salvar as correções.' });
  }
});

// Alunos (pré-rematriculados) de uma turma 2027.1, por código, com status
app.get('/admin/rematricula/turma-destino/:id', autenticar, somenteGestao, async (req, res) => {
  try {
    const cfg = await remConfig();
    const r = await pool.query(
      `SELECT a.id AS aluno_id, a.nome, a.codigo, rm.id AS rem_id, rm.status, rm.aceite_termo, rm.autorizacao_manual,
              rm.matricula_nova_id, rm.recibo_codigo, rm.termo_codigo, rm.valor_taxa
         FROM rematriculas_2027 rm JOIN alunos a ON a.id=rm.aluno_id
        WHERE rm.turma_destino_id=$1 AND rm.semestre=$2
        ORDER BY a.nome`, [req.params.id, cfg.semestre]);
    const itens = [];
    for (const row of r.rows) itens.push({ ...row, quitado: await remQuitado(row.aluno_id, cfg.corte) });
    res.json({ itens });
  } catch (e) { console.error('Erro turma destino rematrícula:', e); res.status(500).json({ erro: 'Erro ao listar os alunos.' }); }
});

// Gestão: relatório consolidado das rematrículas 2027.1 — todas as turmas geradas com a situação de cada aluno.
app.get('/admin/rematricula/relatorio', autenticar, somenteGestao, async (req, res) => {
  try {
    const cfg = await remConfig();
    const turmas = (await pool.query(
      `SELECT t.id, t.nome, t.turno, c.nome AS curso_nome, n.nome AS nivel_nome, og.nome AS origem_nome
         FROM turmas t JOIN niveis n ON n.id=t.nivel_id JOIN cursos c ON c.id=n.curso_id
         LEFT JOIN turmas og ON og.id=t.gerada_de_turma_id
        WHERE t.semestre=$1 AND t.gerada_de_turma_id IS NOT NULL
        ORDER BY t.nome`, [cfg.semestre])).rows;
    const out = [];
    let tot = 0, efet = 0, pagos = 0, pend = 0, aceites = 0, quitados = 0;
    for (const t of turmas) {
      const alunos = (await pool.query(
        `SELECT a.id AS aluno_id, a.nome, a.codigo, rm.status, rm.aceite_termo, rm.matricula_nova_id
           FROM rematriculas_2027 rm JOIN alunos a ON a.id=rm.aluno_id
          WHERE rm.turma_destino_id=$1 AND rm.semestre=$2
          ORDER BY a.nome`, [t.id, cfg.semestre])).rows;
      const lista = []; let te = 0, tp = 0, tpd = 0;
      for (const al of alunos) {
        const quit = await remQuitado(al.aluno_id, cfg.corte);
        if (al.status === 'efetivada') te++; else if (al.status === 'pago') tp++; else tpd++;
        if (al.aceite_termo) aceites++;
        if (quit) quitados++;
        lista.push({ nome: al.nome, codigo: al.codigo, status: al.status, aceite_termo: !!al.aceite_termo, quitado: quit, matriculado: !!al.matricula_nova_id });
      }
      tot += alunos.length; efet += te; pagos += tp; pend += tpd;
      out.push({ id: t.id, nome: t.nome, curso_nome: t.curso_nome, nivel_nome: t.nivel_nome, turno: t.turno, origem_nome: t.origem_nome,
                 total: alunos.length, efetivados: te, pagos: tp, pendentes: tpd, alunos: lista });
    }
    res.json({ semestre: cfg.semestre, gerado_em: new Date().toISOString(),
               resumo: { turmas: turmas.length, total: tot, efetivados: efet, pagos, pendentes: pend, aceite_termo: aceites, quitados },
               turmas: out });
  } catch (e) { console.error('Erro relatório rematrícula:', e); res.status(500).json({ erro: 'Erro ao gerar o relatório.' }); }
});

// Gestão: busca direta de aluno pré-rematriculado nas turmas 2027.1 geradas (por nome ou código),
// para autorizar a rematrícula online sem abrir turma por turma.
app.get('/admin/rematricula/buscar-aluno', autenticar, somenteGestao, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ itens: [] });
    const cfg = await remConfig();
    const termo = '%' + q.replace(/[%_]/g, '\\$&') + '%';
    const r = await pool.query(
      `SELECT a.id AS aluno_id, a.nome, a.codigo,
              rm.id AS rem_id, rm.turma_destino_id, td.nome AS turma_destino_nome,
              rm.status, rm.aceite_termo, rm.autorizacao_manual
         FROM rematriculas_2027 rm
         JOIN alunos a ON a.id = rm.aluno_id
         JOIN turmas td ON td.id = rm.turma_destino_id AND td.gerada_de_turma_id IS NOT NULL
        WHERE rm.semestre = $1 AND (a.nome ILIKE $2 OR a.codigo ILIKE $2)
        ORDER BY a.nome
        LIMIT 30`, [cfg.semestre, termo]);
    const itens = [];
    for (const row of r.rows) itens.push({ ...row, quitado: await remQuitado(row.aluno_id, cfg.corte) });
    res.json({ semestre: cfg.semestre, corte: cfg.corte, itens });
  } catch (e) { console.error('Erro busca aluno rematrícula:', e); res.status(500).json({ erro: 'Erro ao buscar o aluno.' }); }
});

app.use(express.static(PASTA_PUBLIC));
app.get('/', (req, res) => {
  const arquivo = path.join(PASTA_PUBLIC, 'index.html');
  if (fs.existsSync(arquivo)) return res.sendFile(arquivo);
  res.status(200).send('CEMIC Gestão — backend no ar. Adicione o index.html na pasta /public do repositório para servir o sistema por aqui.');
});

// ============================================================
// 12. SAÚDE E INICIALIZAÇÃO
// ============================================================
// ===================== Pré-Matrícula (Pré-Inscrição pública 2027.1) =====================
// Página pública /preinscricao registra interessados; aparecem no Gestão em "Pré-Matrícula".
// Somente o master inicia/efetiva a matrícula (rotina existente, com Termo e Recibo).
app.post('/publico/pre-matricula', async (req, res) => {
  const client = await pool.connect();
  try {
    const b = req.body || {};
    const s = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
    const aluno_nome = s(b.aluno_nome, 160);
    if (!aluno_nome) { client.release(); return res.status(400).json({ erro: 'Informe o nome do aluno.' }); }
    const semestre = '2027.1';
    const nasc = /^\d{4}-\d{2}-\d{2}$/.test(s(b.aluno_nascimento, 10)) ? s(b.aluno_nascimento, 10) : null;
    await client.query('BEGIN');
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, ['prematr-' + semestre]);
    const seqRow = await client.query(`SELECT COUNT(*)::int AS n FROM pre_matriculas WHERE semestre = $1`, [semestre]);
    const seq = (seqRow.rows[0].n || 0) + 1;
    const protocolo = 'PRE-' + semestre + '-' + String(seq).padStart(4, '0');
    const ins = await client.query(
      `INSERT INTO pre_matriculas
         (protocolo, semestre, aluno_nome, aluno_cpf, aluno_nascimento, aluno_whatsapp, aluno_telefone, aluno_email,
          responsavel_nome, responsavel_cpf, responsavel_whatsapp, modulo, turno, unidade, data_inscricao_opcao, como_soube, observacao)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id, protocolo, criado_em`,
      [protocolo, semestre, aluno_nome, s(b.aluno_cpf, 20), nasc, s(b.aluno_whatsapp, 20), s(b.aluno_telefone, 20), s(b.aluno_email, 120),
       s(b.responsavel_nome, 160), s(b.responsavel_cpf, 20), s(b.responsavel_whatsapp, 20), s(b.modulo, 60), s(b.turno, 20),
       s(b.unidade, 120) || 'IEMA Pleno Dr.\u00ba Jo\u00e3o Bacelar Portela', s(b.data_inscricao_opcao, 20), s(b.como_soube, 40), s(b.observacao, 500)]);
    await client.query('COMMIT'); client.release();
    res.status(201).json({ ok: true, id: ins.rows[0].id, protocolo: ins.rows[0].protocolo, criado_em: ins.rows[0].criado_em, semestre });
  } catch (e) { try { await client.query('ROLLBACK'); } catch (_) {} client.release(); console.error('Erro pre-matricula publica:', e); res.status(500).json({ erro: 'Erro ao registrar a pre-inscricao. Tente novamente.' }); }
});
app.get('/admin/pre-matriculas', autenticar, somenteGestao, async (req, res) => {
  try {
    const status = String(req.query.status || '').trim();
    const cond = ['efetivada', 'cancelada', 'pendente'].includes(status) ? ' WHERE status = $1' : '';
    const params = cond ? [status] : [];
    const r = await pool.query(`SELECT * FROM pre_matriculas${cond} ORDER BY criado_em DESC`, params);
    const resumo = await pool.query(`SELECT status, COUNT(*)::int AS n FROM pre_matriculas GROUP BY status`);
    const cont = { pendente: 0, efetivada: 0, cancelada: 0 }; resumo.rows.forEach(x => { cont[x.status] = x.n; });
    res.json({ itens: r.rows, resumo: cont });
  } catch (e) { console.error('Erro listar pre-matriculas:', e); res.status(500).json({ erro: 'Erro ao listar as pre-matriculas.' }); }
});
app.post('/admin/pre-matriculas/:id/iniciar', autenticar, exigirPerfil('master'), async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pm = await client.query(`SELECT * FROM pre_matriculas WHERE id = $1 FOR UPDATE`, [Number(req.params.id)]);
    if (!pm.rows.length) { await client.query('ROLLBACK'); client.release(); return res.status(404).json({ erro: 'Pre-matricula nao encontrada.' }); }
    const p = pm.rows[0];
    if (p.status !== 'pendente') { await client.query('ROLLBACK'); client.release(); return res.status(409).json({ erro: 'Esta pre-matricula ja foi ' + (p.status === 'efetivada' ? 'efetivada' : 'cancelada') + '.' }); }
    const cpf = p.aluno_cpf ? soDigitos(p.aluno_cpf) : null;
    let alunoId = null, alunoCriado = false;
    if (cpf) {
      const ex = await client.query(`SELECT id FROM alunos WHERE cpf = $1`, [cpf]);
      if (ex.rows.length) alunoId = ex.rows[0].id;
    }
    if (!alunoId) {
      const obs = 'Origem: Pre-Matricula ' + (p.protocolo || '') + (p.observacao ? (' \u2014 ' + p.observacao) : '');
      const nova = await client.query(
        `INSERT INTO alunos (nome, data_nascimento, email, cpf, whatsapp, modalidade, observacoes, status)
         VALUES ($1,$2,$3,$4,$5,'pagante',$6,'ativo') RETURNING id`,
        [p.aluno_nome, p.aluno_nascimento || null, p.aluno_email || null, cpf, p.aluno_whatsapp || null, obs]);
      alunoId = nova.rows[0].id; alunoCriado = true;
    }
    let respVinc = false;
    const rcpf = p.responsavel_cpf ? soDigitos(p.responsavel_cpf) : null;
    if (rcpf && cpfValido(rcpf) && p.responsavel_nome) {
      let respId = null;
      const re = await client.query(`SELECT id FROM responsaveis WHERE cpf = $1`, [rcpf]);
      if (re.rows.length) {
        respId = re.rows[0].id;
        await client.query(`UPDATE responsaveis SET nome = $1, whatsapp = COALESCE(NULLIF($2,''), whatsapp) WHERE id = $3`, [p.responsavel_nome, p.responsavel_whatsapp || '', respId]);
      } else {
        const rn = await client.query(`INSERT INTO responsaveis (nome, cpf, whatsapp) VALUES ($1,$2,$3) RETURNING id`, [p.responsavel_nome, rcpf, p.responsavel_whatsapp || null]);
        respId = rn.rows[0].id;
      }
      const jv = await client.query(`SELECT 1 FROM aluno_responsavel WHERE aluno_id = $1 AND responsavel_id = $2`, [alunoId, respId]);
      if (!jv.rows.length) {
        await client.query(`INSERT INTO aluno_responsavel (aluno_id, responsavel_id, parentesco, responsavel_financeiro) VALUES ($1,$2,$3,TRUE)`, [alunoId, respId, 'RESPONSAVEL']);
      }
      respVinc = true;
    }
    await client.query(`UPDATE pre_matriculas SET aluno_id = $2 WHERE id = $1`, [p.id, alunoId]);
    await client.query('COMMIT'); client.release();
    res.json({ ok: true, aluno_id: alunoId, aluno_criado: alunoCriado, responsavel_vinculado: respVinc, protocolo: p.protocolo });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    client.release();
    if (e.code === '23505') return res.status(409).json({ erro: 'Conflito de CPF ao preparar o cadastro. Verifique se o aluno ja existe.' });
    console.error('Erro iniciar matricula (pre-matricula):', e);
    res.status(500).json({ erro: 'Erro ao iniciar a matricula a partir da pre-matricula.' });
  }
});
app.post('/admin/pre-matriculas/:id/efetivar', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(
      `UPDATE pre_matriculas SET status='efetivada', efetivada_em=NOW(), efetivada_por=$2, observacao_interna=$3
         WHERE id=$1 AND status='pendente' RETURNING id`,
      [Number(req.params.id), req.usuario.id, String(req.body.observacao_interna || '').slice(0, 500) || null]);
    if (!r.rows.length) return res.status(409).json({ erro: 'Pre-matricula nao encontrada ou ja processada.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro efetivar pre-matricula:', e); res.status(500).json({ erro: 'Erro ao efetivar a pre-matricula.' }); }
});
app.post('/admin/pre-matriculas/:id/cancelar', autenticar, exigirPerfil('master'), async (req, res) => {
  try {
    const r = await pool.query(
      `UPDATE pre_matriculas SET status='cancelada', observacao_interna=$3, efetivada_em=NOW(), efetivada_por=$2
         WHERE id=$1 AND status<>'efetivada' RETURNING id`,
      [Number(req.params.id), req.usuario.id, String(req.body.observacao_interna || '').slice(0, 500) || null]);
    if (!r.rows.length) return res.status(409).json({ erro: 'Pre-matricula nao encontrada ou ja efetivada.' });
    res.json({ ok: true });
  } catch (e) { console.error('Erro cancelar pre-matricula:', e); res.status(500).json({ erro: 'Erro ao cancelar a pre-matricula.' }); }
});

app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({
      status: (erroInicializacao || falhasMigracao.length) ? 'degradado' : 'ok',
      sistema: 'CEMIC Gestão',
      versao: '4.32 (Rematrícula 2027.1: busca direta de aluno por nome/código nas turmas geradas para autorizar online sem abrir turma; Relatório; editar turma gerada; 2ª Chamada/Reposição)',
      inicializacao: erroInicializacao || 'ok',
      migracoes_com_falha: falhasMigracao
    });
  } catch {
    res.status(500).json({ status: 'erro', detalhe: 'Banco de dados inacessível.' });
  }
});

const PORT = process.env.PORT || 3000;
let erroInicializacao = null;
initDB()
  .catch(e => {
    erroInicializacao = e.message;
    console.error('Falha ao inicializar o banco:', e);
  })
  .finally(() => app.listen(PORT, () => {
    console.log(`CEMIC Gestão — backend v4.10 rodando na porta ${PORT}`);
    if (erroInicializacao) console.error('ATENÇÃO: o sistema subiu com falha de inicialização —', erroInicializacao);
    if (falhasMigracao.length) console.error('ATENÇÃO: migrações com falha —', falhasMigracao.join(' | '));
    marcarAtrasados().catch(() => {});
    setInterval(() => marcarAtrasados().catch(() => {}), 6 * 60 * 60 * 1000);
  }));
