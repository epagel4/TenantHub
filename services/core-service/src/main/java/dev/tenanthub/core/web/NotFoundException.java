package dev.tenanthub.core.web;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Mesmo 404 para "não existe" e "é de outro tenant" (I-04). */
public class NotFoundException extends ResponseStatusException {
  public NotFoundException() {
    super(HttpStatus.NOT_FOUND);
  }
}
