# CANDIDATE (A-07): C1 cap 4.5 h, conditional on the local C1 benchmark (doc 06 §benchmark) showing
# the planned window fits with margin. Not the approved configuration: c1.tfvars (5 h, A-06) stays
# in force until the owner confirms. Global default 6 h unchanged.
watchdog_campaign_max_age_h = { c1 = 4.5 }
