from security.ai_engine import score

samples = [
    "GET /blog/index.php?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--",
    "GET /../../../../../../etc/passwd",
    "GET /blog/index.php/2020/04/04/%3Cscript%3Ealert(1)%3C/script%3E",
]
for s in samples:
    print(f"{s!r:75} -> {score(s):.4f}")