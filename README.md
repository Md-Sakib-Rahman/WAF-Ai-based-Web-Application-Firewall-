source venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload




Datasets List : 

CSIC 2010 HTTP Dataset
CICIDS2017
CIC-IDS2018
ECML/PKDD HTTP Dataset
Kaggle HTTP Attack Dataset



To test the rulebooks :

python3 scripts/evaluate_regex.py \                                                                                                                                          ─╯
    --combined datasets/srbh_test.csv \
    --text-col request_text \
    --label-col label_binary \
    --attack-label 1 \
    --url-decode

result : 

=== Attack catch rate (57393 samples from datasets/srbh_test.csv (label=1)) ===
  Overall caught (any rulebook): 37902/57393 (66.04%)
  Caught by Rulebook A (BLOCK):         6282 (10.95%)
  Caught by Rulebook B (UNCERTAIN_B):  20588 (35.87%)
  Caught by Rulebook C (UNCERTAIN_C):  11032 (19.22%)
  Missed entirely (PASS):              19491 (33.96%)

=== Benign false-positive rate (72923 samples from datasets/srbh_test.csv (label!=1)) ===
  Flagged by Rulebook A (BLOCK):          10 (0.01%)  <- must be ~0%
  Flagged by Rulebook B (UNCERTAIN_B):   466 (0.64%)
  Flagged by Rulebook C (UNCERTAIN_C):  1763 (2.42%)
  Correctly passed (CLEAN):            70684 (96.93%)

  WARNING: Rulebook A flagged 10 benign request(s). Per the phase plan, any A rule with nonzero FP should be demoted to B.