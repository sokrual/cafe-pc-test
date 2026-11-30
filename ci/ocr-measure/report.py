import json, sys
sys.path.insert(0, sys.argv[1]); from score import score, report
truth = json.load(open(sys.argv[2])); res = json.load(open(sys.argv[3], encoding="utf-8-sig"))
report(score(res, truth), sys.argv[4], 0)
