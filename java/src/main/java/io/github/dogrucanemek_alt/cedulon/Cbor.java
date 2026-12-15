package io.github.dogrucanemek_alt.cedulon;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Deterministic CBOR, read and written by the rules of the drafts' Appendix B. */
public final class Cbor {
  private Cbor() {}

  static final int MAX_INPUT = 65536;
  static final int MAX_DEPTH = 16;
  static final long MAX_ITEMS = 4096;
  static final long MAX_STRING = 16384;
  static final long MAX_SAFE = (1L << 53) - 1;

  /** A simple value the strict profile refuses. The holder path admits simple values at least 32. */
  public static final class Simple {
    private final int value;

    public Simple(int value) {
      this.value = value;
    }

    public int value() {
      return value;
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof Simple s && s.value == value;
    }

    @Override
    public int hashCode() {
      return value;
    }
  }

  /** A decoded item: Long, Bytes, String, List of items, CborMap, Boolean, Null, or Simple. */
  public static final class Null {
    public static final Null INSTANCE = new Null();

    private Null() {}

    @Override
    public String toString() {
      return "null";
    }
  }

  /** A byte string, compared by content. */
  public record Bytes(byte[] value) {
    @Override
    public boolean equals(Object o) {
      return o instanceof Bytes b && Arrays.equals(value, b.value);
    }

    @Override
    public int hashCode() {
      return Arrays.hashCode(value);
    }
  }

  /** One key and value of a decoded map, in encoded order. */
  public record Pair(Object key, Object value) {}

  /** A decoded map, keeping the encoded order of its keys. */
  public record CborMap(List<Pair> pairs) {
    public Object get(Object key) {
      for (Pair p : pairs) {
        if (p.key().equals(key)) {
          return p.value();
        }
      }
      return null;
    }

    public boolean has(Object key) {
      for (Pair p : pairs) {
        if (p.key().equals(key)) {
          return true;
        }
      }
      return false;
    }
  }

  /** Reads exactly one deterministic CBOR item. */
  public static Object decode(byte[] data) throws Refusal {
    if (data.length > MAX_INPUT) {
      throw new Refusal("cbor-too-large");
    }
    int[] pos = {0};
    Object v = item(data, pos, 0, false);
    if (pos[0] != data.length) {
      throw new Refusal("cbor-trailing");
    }
    return v;
  }

  /** Like {@link #decode}, and also accepts a one-byte simple value of 32 or more. */
  static Object decodeLoose(byte[] data) throws Refusal {
    if (data.length > MAX_INPUT) {
      throw new Refusal("cbor-too-large");
    }
    int[] pos = {0};
    Object v = item(data, pos, 0, true);
    if (pos[0] != data.length) {
      throw new Refusal("cbor-trailing");
    }
    return v;
  }

  private static long argument(byte[] data, int[] pos, int info) throws Refusal {
    if (info < 24) {
      return info;
    }
    if (info >= 28) {
      throw new Refusal("cbor-indefinite");
    }
    int width = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : 8;
    if (pos[0] + width > data.length) {
      throw new Refusal("cbor-eof");
    }
    long v = 0;
    for (int i = 0; i < width; i++) {
      if (width == 8 && i == 0 && (data[pos[0]] & 0x80) != 0) {
        // A value at or above 2^63 is above every limit below; keep it from going negative.
        throw new Refusal("cbor-too-large");
      }
      v = v << 8 | (data[pos[0] + i] & 0xff);
    }
    long floor = info == 24 ? 24 : info == 25 ? 0x100 : info == 26 ? 0x10000 : 0x100000000L;
    if (v < floor) {
      throw new Refusal("cbor-non-deterministic");
    }
    pos[0] += width;
    return v;
  }

  private static Object item(byte[] data, int[] pos, int depth, boolean loose) throws Refusal {
    if (depth > MAX_DEPTH) {
      throw new Refusal("cbor-too-deep");
    }
    if (pos[0] >= data.length) {
      throw new Refusal("cbor-eof");
    }
    int head = data[pos[0]] & 0xff;
    int major = head >> 5;
    int info = head & 0x1f;
    pos[0]++;
    if (major == 7) {
      switch (info) {
        case 20:
          return Boolean.FALSE;
        case 21:
          return Boolean.TRUE;
        case 22:
          return Null.INSTANCE;
        case 24:
          if (!loose) {
            throw new Refusal("cbor-unsupported");
          }
          if (pos[0] >= data.length) {
            throw new Refusal("cbor-eof");
          }
          int simple = data[pos[0]] & 0xff;
          pos[0]++;
          if (simple < 32) {
            throw new Refusal("cbor-non-deterministic");
          }
          return new Simple(simple);
        default:
          // A float, any other simple value, a reserved value or a break is not in the profile.
          throw new Refusal("cbor-unsupported");
      }
    }
    if (major == 6) {
      throw new Refusal("cbor-unsupported");
    }
    long arg = argument(data, pos, info);
    switch (major) {
      case 0:
        if (arg > MAX_SAFE) {
          throw new Refusal("cbor-too-large");
        }
        return arg;
      case 1:
        // -1 - arg must be at least -(2^53-1), so arg is at most 2^53-2.
        if (arg >= MAX_SAFE) {
          throw new Refusal("cbor-too-large");
        }
        return -1 - arg;
      case 2, 3: {
        if (arg > MAX_STRING) {
          throw new Refusal("cbor-too-large");
        }
        int n = (int) arg;
        if (pos[0] + n > data.length) {
          throw new Refusal("cbor-eof");
        }
        byte[] raw = Arrays.copyOfRange(data, pos[0], pos[0] + n);
        pos[0] += n;
        if (major == 2) {
          return new Bytes(raw);
        }
        try {
          return StandardCharsets.UTF_8.newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(raw))
              .toString();
        } catch (CharacterCodingException e) {
          throw new Refusal("cbor-invalid-text");
        }
      }
      case 4: {
        if (arg > MAX_ITEMS) {
          throw new Refusal("cbor-too-large");
        }
        List<Object> out = new ArrayList<>();
        for (long i = 0; i < arg; i++) {
          out.add(item(data, pos, depth + 1, loose));
        }
        return out;
      }
      default: {
        // major 5: a map, keys in strictly increasing encoded order
        if (arg > MAX_ITEMS) {
          throw new Refusal("cbor-too-large");
        }
        List<Pair> out = new ArrayList<>();
        byte[] previous = null;
        for (long i = 0; i < arg; i++) {
          int start = pos[0];
          Object k = item(data, pos, depth + 1, loose);
          byte[] encoded = Arrays.copyOfRange(data, start, pos[0]);
          if (previous != null) {
            int c = Arrays.compareUnsigned(encoded, previous);
            if (c == 0) {
              throw new Refusal("cbor-duplicate-key");
            }
            if (c < 0) {
              throw new Refusal("cbor-non-deterministic");
            }
          }
          previous = encoded;
          out.add(new Pair(k, item(data, pos, depth + 1, loose)));
        }
        return new CborMap(out);
      }
    }
  }

  /** The deterministic encoding of an item without maps, or null for a map. */
  public static byte[] encode(Object v) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    return write(out, v) ? out.toByteArray() : null;
  }

  private static boolean write(ByteArrayOutputStream out, Object v) {
    if (v instanceof Null) {
      out.write(0xf6);
    } else if (v instanceof Boolean b) {
      out.write(b ? 0xf5 : 0xf4);
    } else if (v instanceof Long x) {
      if (x >= 0) {
        head(out, 0, x);
      } else {
        head(out, 1, -1 - x);
      }
    } else if (v instanceof Bytes b) {
      head(out, 2, b.value().length);
      out.writeBytes(b.value());
    } else if (v instanceof String s) {
      byte[] u = s.getBytes(StandardCharsets.UTF_8);
      head(out, 3, u.length);
      out.writeBytes(u);
    } else if (v instanceof List<?> items) {
      head(out, 4, items.size());
      for (Object e : items) {
        if (!write(out, e)) {
          return false;
        }
      }
    } else {
      return false;
    }
    return true;
  }

  private static void head(ByteArrayOutputStream out, int major, long arg) {
    int m = major << 5;
    if (arg < 24) {
      out.write(m | (int) arg);
    } else if (arg < 1L << 8) {
      out.write(m | 24);
      out.write((int) arg);
    } else if (arg < 1L << 16) {
      out.write(m | 25);
      out.writeBytes(ByteBuffer.allocate(2).putShort((short) arg).array());
    } else if (arg < 1L << 32) {
      out.write(m | 26);
      out.writeBytes(ByteBuffer.allocate(4).putInt((int) arg).array());
    } else {
      out.write(m | 27);
      out.writeBytes(ByteBuffer.allocate(8).putLong(arg).array());
    }
  }
}
