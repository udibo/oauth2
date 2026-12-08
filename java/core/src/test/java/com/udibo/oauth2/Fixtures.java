package com.udibo.oauth2;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.json.JsonFactory;

/**
 * Reads the shared files every implementation passes: {@code conformance/vectors/*.json} and {@code
 * spec/*.yaml}. Records which vector files were loaded, for the vector-load gate.
 */
public final class Fixtures {
  private static final JsonFactory JSON = JsonFactory.builder().build();
  static final Set<String> LOADED_VECTORS = ConcurrentHashMap.newKeySet();

  private Fixtures() {}

  public static Path repository() {
    return Path.of(System.getProperty("udibo.repository.dir", "../.."));
  }

  @SuppressWarnings("unchecked")
  public static Map<String, Object> vector(String file) {
    LOADED_VECTORS.add(file);
    return (Map<String, Object>) json(read(repository().resolve("conformance/vectors/" + file)));
  }

  @SuppressWarnings("unchecked")
  public static List<Map<String, Object>> cases(String file, String section) {
    return (List<Map<String, Object>>) vector(file).get(section);
  }

  @SuppressWarnings("unchecked")
  public static Map<String, Object> spec(String file) {
    return (Map<String, Object>)
        new Load(LoadSettings.builder().build())
            .loadFromString(read(repository().resolve("spec/" + file)));
  }

  private static String read(Path path) {
    try {
      return Files.readString(path);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Parses JSON into maps, lists, strings, booleans, Long/BigInteger, BigDecimal and null. */
  public static Object json(String text) {
    try (JsonParser parser = JSON.createParser(ObjectReadContext.empty(), text)) {
      return value(parser, parser.nextToken());
    }
  }

  private static Object value(JsonParser parser, JsonToken token) {
    return switch (token) {
      case START_OBJECT -> {
        Map<String, Object> map = new LinkedHashMap<>();
        for (JsonToken t = parser.nextToken(); t != JsonToken.END_OBJECT; t = parser.nextToken()) {
          String name = parser.currentName();
          map.put(name, value(parser, parser.nextToken()));
        }
        yield map;
      }
      case START_ARRAY -> {
        List<Object> list = new ArrayList<>();
        for (JsonToken t = parser.nextToken(); t != JsonToken.END_ARRAY; t = parser.nextToken()) {
          list.add(value(parser, t));
        }
        yield list;
      }
      case VALUE_STRING -> parser.getString();
      case VALUE_NUMBER_INT -> {
        BigInteger n = parser.getBigIntegerValue();
        yield n.bitLength() < 64 ? (Object) n.longValue() : n;
      }
      case VALUE_NUMBER_FLOAT -> parser.getDecimalValue();
      case VALUE_TRUE -> true;
      case VALUE_FALSE -> false;
      default -> null;
    };
  }
}
