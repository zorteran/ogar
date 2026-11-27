// Tiny in-page event bus (network state, live state, toasts).
const target = new EventTarget();

export function emit(name, detail) {
  target.dispatchEvent(new CustomEvent(name, { detail }));
}

export function on(name, fn) {
  const handler = (event) => fn(event.detail);
  target.addEventListener(name, handler);
  return () => target.removeEventListener(name, handler);
}
