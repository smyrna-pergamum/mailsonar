/* Sonar sound: synthesised with the Web Audio API (no audio files).
   Off by default; the AudioContext is created on the first user click that turns it on.
   ping()  – the outgoing pulse: a sine "pling" with a slight pitch drop and an underwater delay tail.
   echo()  – the return from a contact: quieter, darker, panned to where the contact is. */
window.Sonar = (() => {
  'use strict';
  let ctx = null, master = null, wet = null, enabled = false;

  function init() {
    if (ctx) return;
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    ctx = new AC();
    master = ctx.createGain();
    master.gain.value = .5;
    const comp = ctx.createDynamicsCompressor();
    master.connect(comp).connect(ctx.destination);
    /* shared tail: delay with filtered feedback = water reverberation */
    wet = ctx.createGain(); wet.gain.value = .45;
    const delay = ctx.createDelay(1.5); delay.delayTime.value = .34;
    const fb = ctx.createGain(); fb.gain.value = .38;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 1400;
    wet.connect(delay); delay.connect(lp); lp.connect(fb); fb.connect(delay); lp.connect(master);
  }

  function tone({ freq = 1250, drop = .94, gain = .32, decay = 1.6, pan = 0, cutoff = 6000, delay = 0, send = 1 }) {
    if (!enabled || !ctx) return;
    const t = ctx.currentTime + delay;
    const osc = ctx.createOscillator(); osc.type = 'sine';
    osc.frequency.setValueAtTime(freq, t);
    osc.frequency.exponentialRampToValueAtTime(freq * drop, t + decay);
    /* a quiet octave partial gives the metallic "ping" */
    const over = ctx.createOscillator(); over.type = 'sine';
    over.frequency.setValueAtTime(freq * 2.01, t);
    const og = ctx.createGain(); og.gain.value = .12;
    const env = ctx.createGain();
    env.gain.setValueAtTime(0, t);
    env.gain.linearRampToValueAtTime(gain, t + .008);
    env.gain.exponentialRampToValueAtTime(.0001, t + decay);
    const f = ctx.createBiquadFilter(); f.type = 'lowpass'; f.frequency.value = cutoff;
    const p = ctx.createStereoPanner ? ctx.createStereoPanner() : null;
    osc.connect(env); over.connect(og).connect(env);
    env.connect(f);
    const out = p ? (p.pan.value = Math.max(-1, Math.min(1, pan)), f.connect(p), p) : f;
    out.connect(master);
    const s = ctx.createGain(); s.gain.value = send; out.connect(s).connect(wet);
    osc.start(t); over.start(t); osc.stop(t + decay + .05); over.stop(t + decay + .05);
  }

  return {
    get enabled() { return enabled; },
    set(on) {
      enabled = !!on;
      if (enabled) { init(); if (ctx && ctx.state === 'suspended') ctx.resume(); }
      return enabled;
    },
    ping(opts = {}) { tone({ freq: 1250, gain: .3, decay: 1.7, ...opts }); },
    echo(opts = {}) { tone({ freq: 1180, drop: .97, gain: .12, decay: 1.1, cutoff: 1800, send: .6, ...opts }); },
    click(pan = 0) { tone({ freq: 1600, gain: .14, decay: .7, pan, send: .5 }); }
  };
})();
