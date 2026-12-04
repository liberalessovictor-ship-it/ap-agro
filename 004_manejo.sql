-- ============================================================
-- Manejo: operações no talhão (semeadura, adubação, pulverização, colheita e outras)
-- Rodar UMA vez no SQL Editor do Supabase. Pode rodar de novo sem problema.
-- ============================================================
CREATE TABLE IF NOT EXISTS operacoes (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    talhao_id      uuid NOT NULL REFERENCES talhoes(id) ON DELETE CASCADE,
    safra_id       uuid REFERENCES safras(id) ON DELETE SET NULL,
    tipo           text NOT NULL CHECK (tipo IN ('semeadura','adubacao','pulverizacao','colheita','outra')),
    status         text NOT NULL DEFAULT 'realizada' CHECK (status IN ('planejada','realizada')),
    data_inicio    date NOT NULL,
    data_fim       date,
    area_ha        real,
    responsavel    text NOT NULL DEFAULT '',
    operador       text NOT NULL DEFAULT '',
    maquina        text NOT NULL DEFAULT '',
    custo_ha       real,                               -- R$/ha (opcional)
    observacoes    text NOT NULL DEFAULT '',
    dados          jsonb NOT NULL DEFAULT '{}'::jsonb, -- informações técnicas de cada tipo de operação
    criado_em      timestamptz NOT NULL DEFAULT now(),
    atualizado_em  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS operacoes_talhao_idx ON operacoes(talhao_id, data_inicio DESC);
CREATE INDEX IF NOT EXISTS operacoes_safra_idx ON operacoes(safra_id);
