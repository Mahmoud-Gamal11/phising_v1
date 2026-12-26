package com.phishbust;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Entry point for the PhishBust backend application.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class PhishBustApplication {

    public static void main(String[] args) {
        SpringApplication.run(PhishBustApplication.class, args);
    }
}
