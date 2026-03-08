import subprocess as sp
from os import system as run

def t(cmd):
    sp.Popen(cmd, shell=True)
    run(cmd)
