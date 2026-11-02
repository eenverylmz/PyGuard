import sys
import yaml

config = yaml.safe_load(sys.argv[1])
other = yaml.load(sys.argv[1], Loader=yaml.SafeLoader)
