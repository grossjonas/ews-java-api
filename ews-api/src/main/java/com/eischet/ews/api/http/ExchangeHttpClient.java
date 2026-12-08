package com.eischet.ews.api.http;

import com.eischet.ews.api.core.exception.http.EWSHttpException;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.util.Map;

public interface ExchangeHttpClient extends Closeable {

    interface Request {

        void setUrl(URL toURL);

        void setRequestMethod(String get);

        void setAllowAutoRedirect(boolean b);

        void setPreAuthenticate(boolean preAuthenticate);

        void setTimeout(int timeout);

        void setContentType(String s);

        void setAccept(String s);

        void setUserAgent(String userAgent);

        void setAcceptGzipEncoding(boolean acceptGzipEncoding);

        void setHeaders(Map<String, String> httpHeaders);

        void setUseDefaultCredentials(boolean useDefaultCredentials);

        void prepareConnection();

        void close() throws IOException;

        /**
         * Aborts this request if its execution is still in flight, tearing down the underlying
         * connection instead of consuming the response body. Unlike {@link #close()}, this is
         * safe for hanging/streaming requests whose response never ends: close() would block
         * forever waiting for an end of stream that never comes.
         * <p>
         * Implementations must be idempotent.
         */
        default void abort() throws IOException {
            throw new UnsupportedOperationException("abort is not supported by this HTTP client");
        }

        OutputStream getOutputStream() throws EWSHttpException;

        int executeRequest() throws IOException, EWSHttpException;

        int getResponseCode() throws EWSHttpException;

        InputStream getInputStream() throws EWSHttpException, IOException;

        void setAllowAuthentication(boolean b);

        String getResponseHeaderField(String headerName) throws EWSHttpException;

        Map<String, String> getResponseHeaders() throws EWSHttpException;

        String getResponseContentType() throws EWSHttpException;

        void setCredentials(String domain, String user, String pwd);

        URL getUrl();

        String getContentEncoding() throws EWSHttpException;

        String getRequestMethod();

        Map<String, String> getRequestProperty() throws EWSHttpException;

        InputStream getErrorStream() throws EWSHttpException;

        String getResponseText() throws EWSHttpException;
    }

    Request createRequest();
    Request createPoolingRequest();

}
