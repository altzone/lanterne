// Base de connaissances : contenu, sources et règles apprises.
import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { api } from "../api";
import { t, typeLabel } from "../i18n";
import { run } from "../lib/util";
import type { Knowledge } from "../types";

export function KnowledgeCard() {
  const [kb, setKb] = useState<Knowledge | null>(null);

  useEffect(() => {
    let alive = true;
    void api
      .knowledge()
      .then((k) => alive && setKb(k))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  if (!kb) return <p className="dim">{t("kb.intro")}</p>;
  const { stats, learned } = kb;
  const forget = async (id: string) => {
    const next = await run(api.forgetKnowledge(id));
    if (next) setKb(next);
  };

  return (
    <div className="kb">
      <p className="dim">{t("kb.intro")}</p>
      <dl className="kb-stats">
        <div>
          <dt>{t("kb.vendors")}</dt>
          <dd>{stats.vendors.toLocaleString()}</dd>
        </div>
        <div>
          <dt>{t("kb.rules")}</dt>
          <dd>{stats.rules.toLocaleString()}</dd>
        </div>
        <div>
          <dt>{t("kb.recog")}</dt>
          <dd>{stats.recog.toLocaleString()}</dd>
        </div>
        <div>
          <dt>{t("kb.learned")}</dt>
          <dd>{learned.length.toLocaleString()}</dd>
        </div>
      </dl>

      <h4 className="kb-title">{t("kb.learned")}</h4>
      {learned.length === 0 ? (
        <p className="dim small">{t("kb.learned.none")}</p>
      ) : (
        <ul className="kb-rules">
          {learned.map((r) => (
            <li key={r.id}>
              <span className="dim small">{t("kb.scope." + r.scope)}</span>
              <span className="kb-rule-value" title={r.value}>{r.label || r.value}</span>
              <span>→ {typeLabel(r.type)}</span>
              <button type="button" className="kb-forget" title={t("kb.forget")} aria-label={t("kb.forget")} onClick={() => void forget(r.id)}>
                <Trash2 size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}

      <h4 className="kb-title">{t("kb.sources")}</h4>
      <ul className="kb-sources dim small">
        {stats.sources.map((s) => (
          <li key={s.name}>
            {s.name} — {s.licence} — {s.count.toLocaleString()}
            {s.revision ? ` (${s.revision})` : ""}
          </li>
        ))}
      </ul>
    </div>
  );
}
