const REPOSITORY = 'https://github.com/Nana-K-Yentumey/SentryWatch';

/** Says what a visitor to the browser demo is looking at. */
export default function DemoBanner() {
  return (
    <div className="demo-banner">
      <strong>Live demo</strong>
      <span>
        Real alerts from replaying six attack-lab recordings through SentryWatch. It runs in your
        browser: try anything, nothing is blocked, and reloading resets it.
      </span>
      <a href={REPOSITORY}>View the code on GitHub</a>
    </div>
  );
}
