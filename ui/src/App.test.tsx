import { describe, expect, it } from 'vitest';
import { renderToString } from 'react-dom/server';
import App from './App';

describe('MobiusMesh UI', () => {
  it('renders loading shell cleanly', () => {
    const html = renderToString(<App />);
    expect(html).toContain('mobiusd');
  });
});
