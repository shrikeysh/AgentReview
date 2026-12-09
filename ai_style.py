import sys

def total(orders):
    total = 0
    for o in orders:
        total += o.amount
    return total

def has_negative(xs):
    found = False
    for x in xs:
        if x < 0:
            found = True
            break
    return found

def doubled(xs):
    out = []
    for x in xs:
        out.append(x * 2)
    return out

a = sys.argv[1]
b = sys.argv[2]
