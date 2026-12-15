"""
Replaying each attack alone, alongside the full replay.

Behaviour detectors look back over a window, so a detection made inside
one attack's time window can rest on an earlier attack's traffic. Giving
each attack its own fresh engine, fed only the packets inside its window,
shows whether the attack would be detected on its own traffic.
"""

import time
from collections.abc import Callable, Sequence

from app.detection.models import Detection, Detector
from app.evaluation.recording import Episode
from app.evaluation.scoring import in_window
from app.services.parser import ParsedPacket


class EpisodeIsolation:
    """
    Wraps a detector for a full replay and replays each attack alone too.

    Every packet goes to the wrapped detector, whose detections are
    returned as usual. A packet inside an attack's time window also goes to
    a fresh detector kept for that attack; its detections are collected in
    `alone`, by episode ID. Time spent on those is kept in `seconds_alone`,
    so it can be left out of the full replay's throughput.
    """

    def __init__(
        self,
        detector: Detector,
        episodes: Sequence[Episode],
        make_detector: Callable[[], Detector],
    ):
        """
        Args:
            detector: The engine for the full replay
            episodes: The attacks to replay alone
            make_detector: Builds a fresh engine, with no history
        """
        self._detector = detector
        self._episodes = list(episodes)
        self._make_detector = make_detector
        self._engines: dict[int, Detector] = {}
        self.alone: dict[int, list[Detection]] = {e.episode_id: [] for e in self._episodes}
        self.seconds_alone = 0.0

    def inspect(self, packet: ParsedPacket) -> list[Detection]:
        """Detections of the full replay; feeds the attacks' own engines on the side."""
        started = time.perf_counter()
        for episode in self._episodes:
            if in_window(packet.timestamp, episode):
                engine = self._engines.get(episode.episode_id)
                if engine is None:
                    engine = self._engines[episode.episode_id] = self._make_detector()
                self.alone[episode.episode_id].extend(engine.inspect(packet))
        self.seconds_alone += time.perf_counter() - started
        return self._detector.inspect(packet)
