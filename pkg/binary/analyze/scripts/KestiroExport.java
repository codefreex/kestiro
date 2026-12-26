// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//Writes every function of the current program and the functions it calls as JSON.
//Usage: analyzeHeadless ... -postScript KestiroExport.java <output.json>
//@category Kestiro

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;

public class KestiroExport extends GhidraScript {

	private static final int MAX_FUNCTIONS = 200000;

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			printerr("KestiroExport needs the output file as its argument");
			return;
		}
		FunctionManager fm = currentProgram.getFunctionManager();
		List<Function> all = new ArrayList<>();
		for (FunctionIterator it = fm.getFunctions(true); it.hasNext() && all.size() < MAX_FUNCTIONS;) {
			all.add(it.next());
		}
		for (FunctionIterator it = fm.getExternalFunctions(); it.hasNext() && all.size() < MAX_FUNCTIONS;) {
			all.add(it.next());
		}
		StringBuilder sb = new StringBuilder();
		sb.append("{\"tool\":\"ghidra\",\"tool_version\":").append(quote(Application.getApplicationVersion()));
		sb.append(",\"functions\":[");
		boolean first = true;
		for (Function f : all) {
			if (monitor.isCancelled()) {
				break;
			}
			String name = f.getName();
			boolean external = f.isExternal() || f.isThunk();
			if (f.isThunk()) {
				Function target = f.getThunkedFunction(true);
				if (target != null) {
					name = target.getName();
				}
			}
			Set<String> callees = new TreeSet<>();
			if (!f.isExternal()) {
				for (Function c : f.getCalledFunctions(monitor)) {
					Function t = c.isThunk() ? c.getThunkedFunction(true) : c;
					callees.add(t != null ? t.getName() : c.getName());
				}
			}
			if (!first) {
				sb.append(',');
			}
			first = false;
			sb.append("{\"name\":").append(quote(name));
			sb.append(",\"entry\":").append(quote("0x" + f.getEntryPoint().toString()));
			sb.append(",\"external\":").append(external);
			sb.append(",\"calls\":[");
			boolean firstCall = true;
			for (String c : callees) {
				if (!firstCall) {
					sb.append(',');
				}
				firstCall = false;
				sb.append(quote(c));
			}
			sb.append("]}");
		}
		sb.append("]}");
		try (Writer w = new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)) {
			w.write(sb.toString());
		}
	}

	private static String quote(String s) {
		if (s == null) {
			return "\"\"";
		}
		StringBuilder b = new StringBuilder("\"");
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '"':
					b.append("\\\"");
					break;
				case '\\':
					b.append("\\\\");
					break;
				default:
					if (c < 0x20) {
						b.append(String.format("\\u%04x", (int) c));
					} else {
						b.append(c);
					}
			}
		}
		return b.append('"').toString();
	}
}
