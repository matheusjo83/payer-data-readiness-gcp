# Guardrails during the C1 period (A-06, offline configuration only; applying it needs its gate).
# C1 at most 5 h; every other or unlabelled campaign resource also gets 5 h while this map has a
# single key (fail toward the shorter cap). The global default stays 6 h. Cap study: doc 06.
watchdog_campaign_max_age_h = { c1 = 5 }
