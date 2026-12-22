# Nothing here is cryptography, although the names look like it.
from myapp import rsa, padding, box

rsa.generate(2048)
padding.OAEP()
box.sign("RS256")
algorithm = "RS256"
hash("sha256")
design = {"alg": "RS256"}
