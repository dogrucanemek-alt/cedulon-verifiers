package io.github.dogrucanemek_alt.cedulon;

/** A named refusal of the drafts' Appendix B or of a claim rule. */
public final class Refusal extends Exception {
  private static final long serialVersionUID = 1L;

  public Refusal(String name) {
    super(name, null, false, false);
  }
}
