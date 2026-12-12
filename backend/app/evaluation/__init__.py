"""
Measuring detection against labelled recordings.

A recording is a directory holding capture.pcap, labels.csv (the attack
episodes: ground truth) and manifest.json (the role of each lab host), as
written by lab/run_lab.py. Evaluation replays the capture, groups the
detections into alerts the way the live engine does, and scores the alerts
against the episodes.
"""
