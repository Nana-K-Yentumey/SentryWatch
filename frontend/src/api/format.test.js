import { describe, expect, it } from 'vitest';
import {
  attackIdsIn,
  attackUrl,
  describeDetectorParams,
  formatDuration,
  formatEvidenceValue,
  formatTimestamp,
  humaniseKey,
} from './format';

describe('ATT&CK links', () => {
  it('finds each technique once', () => {
    expect(attackIdsIn('docs/DETECTIONS.md; MITRE ATT&CK T1110.001, T1046, T1110.001')).toEqual([
      'T1110.001',
      'T1046',
    ]);
  });

  it('finds none in empty text', () => {
    expect(attackIdsIn(null)).toEqual([]);
  });

  it('links sub-techniques to their own page', () => {
    expect(attackUrl('T1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/');
  });
});

describe('describeDetectorParams', () => {
  it('describes the brute-force detector', () => {
    const params = { min_attempts: 10, window_seconds: 60, ports: [21, 22, 23, 3389] };

    expect(describeDetectorParams(params)).toBe(
      '10+ login attempts in 60 s, ports 21, 22, 23, 3389'
    );
  });

  it('describes the port scan detector', () => {
    const params = { min_ports: 15, window_seconds: 10, max_established_share: 0.5 };

    expect(describeDetectorParams(params)).toBe('15+ ports in 10 s, at most 50% connected');
  });

  it('describes nothing without parameters', () => {
    expect(describeDetectorParams(null)).toBe('');
  });
});

describe('evidence', () => {
  it('turns keys into labels', () => {
    expect(humaniseKey('distinct_ports')).toBe('Distinct ports');
    expect(humaniseKey('window_s')).toBe('Window (s)');
  });

  it('shows values compactly', () => {
    expect(formatEvidenceValue([22, 80])).toBe('22, 80');
    expect(formatEvidenceValue(true)).toBe('yes');
    expect(formatEvidenceValue(0.666)).toBe('0.67');
    expect(formatEvidenceValue(null)).toBe('—');
  });
});

describe('times', () => {
  it('formats durations by their largest unit', () => {
    expect(formatDuration(45)).toBe('45s');
    expect(formatDuration(3725)).toBe('1h 2m 5s');
    expect(formatDuration(90061)).toBe('1d 1h 1m');
    expect(formatDuration(null)).toBe('—');
  });

  it('shows a dash for a missing time and keeps text that is not a time', () => {
    expect(formatTimestamp(null)).toBe('—');
    expect(formatTimestamp('not a time')).toBe('not a time');
  });
});
