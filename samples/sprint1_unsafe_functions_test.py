def a(x):
    compile("1+1", "<x>", "eval")
    return globals()