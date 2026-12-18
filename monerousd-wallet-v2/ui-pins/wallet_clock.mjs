// The virtual network can advance several minutes while a local wallet
// request is on the host's IPC queue. During a press the browser consumes
// at most one ms per host ms. Every other tick is delivered in order once
// the interaction ends. The driver keeps its independent wall timeout.
export class WalletClock {
  constructor(at) { this.at = at; this.review = null; }
  beginReview(host) {
    if (this.review) throw Error('overlapping wallet reviews');
    this.review = {at:this.at, host};
  }
  endReview() { this.review = null; }
  advance(network, host) {
    const tick = this.review
      ? Math.min(network, this.review.at + Math.max(0, Math.floor(host - this.review.host)))
      : network;
    const delta = Math.max(0, tick - this.at);
    this.at += delta;
    return delta;
  }
}
