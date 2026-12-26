import hashlib

a = b"teste de verificacao"
res32 = hashlib.shake_256(a).digest(32)
res64 = hashlib.shake_256(a).digest(64)

# Ambos produzem exatamente:
# 04b84cc826c4261b0327f685e9c1fbc0b1d9790df680095660f61d6039d5a06e
assert res32 == res64[:32]  # True

print(res32)