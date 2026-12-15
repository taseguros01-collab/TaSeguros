-- A etapa em andamento permanece registrada em stage.
-- O CRM exibe Encerrados quando closure_reason está preenchido.
ALTER TABLE leads ADD COLUMN closure_reason TEXT NOT NULL DEFAULT ''
  CHECK (closure_reason IN ('', 'nao_solicitou', 'sem_interesse'));
