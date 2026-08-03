from security.ai_engine import score

samples_wrong_shape = [
    "search=O'Brien's Pub",
]
samples_realistic_shape = [
    "GET /blog/index.php/search?q=O%27Brien%27s+Pub",
    "GET /blog/index.php/2020/04/04/some-post/",
    "GET /blog/wp-content/uploads/2020/04/photo.jpg",
    "GET /blog/index.php/comments/feed/",
]
for s in samples_wrong_shape + samples_realistic_shape:
    print(f"{s!r:65} -> {score(s):.4f}")